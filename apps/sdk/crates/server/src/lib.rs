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
/// guards, distinct pool scopes and pre-endpoint capacity) the server performs
/// in phase 2, with the egress resolved from the config (an enabled upstream
/// proxy wins over Tor, exactly like `pick_upstream` in `phase_validate`).
#[doc(hidden)]
pub fn validate_config_route_pools(
    config: &proxy_config::Config,
    users: &auth::UsersConfig,
) -> anyhow::Result<()> {
    let upstream = crate::upstream::pick_upstream(&config.upstream, None, None, None, false)?;
    crate::route::validate_route_configuration(config, users, upstream.is_some())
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
