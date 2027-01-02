//! SOCKS5 server runtime library. The API surface covers lifecycle handles
//! and server configuration; command-line process initialization remains in
//! the binary.

#![warn(missing_docs)]

mod api;
mod config;
mod validation;

#[path = "server/dns_wiring.rs"]
mod dns_wiring;

/// Onion-service hosting shell (`spawn_services`), behind `onion-service`.
mod onion;

#[path = "server/egress/route.rs"]
mod route;

/// Hidden CLI hook: validate a config exactly as the server does before
/// binding (the same shared validation as `config check`, `restart`,
/// mcp-jack writes and `phase_validate`). The auth-exposure guard uses the
/// CLI startup setting `require_auth_for_non_loopback = true`.
#[doc(hidden)]
pub fn validate_config_route_pools(
    config: &proxy_config::Config,
    users: &auth::UsersConfig,
    config_path: &std::path::Path,
    pt_binary: &tor_socks5_runtime::pt::PtBinary,
) -> anyhow::Result<()> {
    validation::validate_startup_config(
        config,
        users,
        config_path,
        validation::UpstreamOverrides::default(),
        true,
        pt_binary,
    )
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

pub use validation::{
    load_users, validate_config_file, validate_startup_config, UpstreamOverrides,
};
