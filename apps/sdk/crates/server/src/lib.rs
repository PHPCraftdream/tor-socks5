//! SOCKS5 server runtime library. The API surface covers lifecycle handles
//! and server configuration; command-line process initialization remains in
//! the binary.

#![warn(missing_docs)]

mod api;
mod config;

#[path = "server/dns_wiring.rs"]
mod dns_wiring;

/// Onion-service hosting shell (`spawn_services`), behind `onion-service`.
mod onion;

#[path = "server/egress/route.rs"]
mod route;

// This is an internal implementation module, not part of the SDK surface.
#[path = "server/server.rs"]
mod server;

#[path = "server/startup.rs"]
mod startup;

#[path = "server/auth_controls/registry_refresh.rs"]
mod user_registry_refresh;

#[path = "server/egress/upstream.rs"]
mod upstream;

pub use api::{
    DnsStartupPolicy, PtBinary, Server, ServerBuilder, ServerError, ServerHandle, ServerMetrics,
    ServerStage, ServerStatus,
};
pub use config::Config;

/// Validate a startup configuration before the server is spawned.
///
/// Runs the pre- and post-compatibility checks, rejects the mutually
/// exclusive combination of an upstream egress with the DNS listener, and
/// verifies owner and account routing rules. `config_path` is the path the
/// configuration was loaded from (used for route ownership diagnostics).
///
/// # Errors
///
/// Returns an error describing the first validation failure encountered.
pub fn validate_startup_config(
    cfg: &Config,
    users: &auth::UsersConfig,
    config_path: &std::path::Path,
    upstream: bool,
    pt: &PtBinary,
) -> anyhow::Result<()> {
    startup::validate_pre_compatibility(
        cfg.pre_proxies.is_some(),
        cfg.dns_server.enabled,
        cfg.onion_services.iter().any(|s| s.enabled),
        upstream,
    )?;
    route::validate_post_compatibility(
        cfg.post_proxies.is_some(),
        cfg.dns_server.enabled,
        upstream,
    )?;
    anyhow::ensure!(
        !(upstream && cfg.dns_server.enabled),
        "DNS listener requires Tor egress"
    );
    tor_socks5_runtime::tor_setup::validate_owner_routes(cfg, users, config_path, pt)?;
    route::validate_account_routes(
        users,
        cfg.pre_proxies.as_ref(),
        cfg.post_proxies.as_ref(),
        cfg.dns_server.enabled,
        upstream,
    )
}
