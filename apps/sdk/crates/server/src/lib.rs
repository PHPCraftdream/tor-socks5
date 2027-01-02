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

/// Hidden CLI hook: run the same startup route/pool validation (compatibility
/// guards, distinct pool scopes, pre-endpoint capacity and the owner-aware
/// account route check) the server performs in phase 2, with the egress
/// resolved from the config (an enabled upstream proxy wins over Tor, exactly
/// like `pick_upstream` in `phase_validate`). `config_path` and `pt_binary`
/// must be the real server inputs (`PtBinary::Environment` for the CLI), so
/// `validate_owner_routes` builds the same owner template as startup.
///
/// The auth-exposure guard from `phase_validate` is applied with
/// `require_auth_for_non_loopback = true` — the CLI startup setting — so a
/// configured-but-missing/empty registry or an anonymous non-loopback listener
/// fails here exactly like it fails at startup.
#[doc(hidden)]
pub fn validate_config_route_pools(
    config: &proxy_config::Config,
    users: &auth::UsersConfig,
    config_path: &std::path::Path,
    pt_binary: &tor_socks5_runtime::pt::PtBinary,
) -> anyhow::Result<()> {
    let upstream = crate::upstream::pick_upstream(&config.upstream, None, None, None, false)?;
    server::phases::validate_auth_exposure(config, true, users.users.is_empty())?;
    tor_socks5_runtime::tor_setup::validate_owner_routes(config, users, config_path, pt_binary)?;
    crate::route::validate_route_configuration(config, users, upstream.is_some())
}

// This is an internal implementation module, not part of the SDK surface.
#[path = "server/server.rs"]
mod server;

#[path = "server/startup.rs"]
mod startup;

#[path = "server/auth_controls/publication_checks.rs"]
mod publication_checks;

#[path = "server/auth_controls/registry_refresh.rs"]
mod user_registry_refresh;

#[path = "server/egress/upstream.rs"]
mod upstream;

pub use api::{
    DnsStartupPolicy, PoolControl, PoolHop, PtBinary, Server, ServerBuilder, ServerError,
    ServerHandle, ServerMetrics, ServerStage, ServerStatus,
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

/// Validate a startup configuration before the server is spawned, applying
/// upstream CLI overrides.
///
/// Like [`validate_startup_config`], but instead of a plain upstream flag,
/// takes the CLI upstream overrides `(address, user, pass,
/// force_disable)` and resolves them against `cfg.upstream` using the same
/// "CLI overrides config" rule as the server startup path. The resolved
/// "upstream enabled" decision feeds the same validation checks.
///
/// `config_path` is the path the configuration was loaded from (used for
/// route ownership diagnostics).
///
/// # Errors
///
/// Returns an error describing the first validation failure encountered,
/// including an invalid resolved upstream address or credentials.
pub fn validate_startup_config_with_upstream_overrides(
    cfg: &Config,
    users: &auth::UsersConfig,
    config_path: &std::path::Path,
    upstream: (Option<&str>, Option<&str>, Option<&str>, bool),
    pt: &PtBinary,
) -> anyhow::Result<()> {
    let (cli_address, cli_user, cli_pass, force_disable) = upstream;
    let has_upstream = upstream::pick_upstream(
        &cfg.upstream,
        cli_address,
        cli_user,
        cli_pass,
        force_disable,
    )?
    .is_some();
    validate_startup_config(cfg, users, config_path, has_upstream, pt)
}
