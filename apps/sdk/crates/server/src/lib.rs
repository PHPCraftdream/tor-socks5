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

/// Hidden CLI hook: run the same startup route/pool validation (distinct
/// pool scopes and pre-endpoint capacity) the server performs in phase 2,
/// with the Tor egress (`upstream = false`).
#[doc(hidden)]
pub fn validate_config_route_pools(
    config: &proxy_config::Config,
    users: &auth::UsersConfig,
) -> anyhow::Result<()> {
    crate::route::validate_account_routes(
        users,
        config.pre_proxies.as_ref(),
        config.post_proxies.as_ref(),
        config.dns_server.enabled,
        false,
    )
}

// This is an internal implementation module, not part of the SDK surface.
#[path = "server/server.rs"]
mod server;

#[path = "server/startup.rs"]
mod startup;

#[path = "server/egress/upstream.rs"]
mod upstream;

pub use api::{
    DnsStartupPolicy, PtBinary, Server, ServerBuilder, ServerError, ServerHandle, ServerMetrics,
    ServerStage, ServerStatus,
};
pub use config::Config;
