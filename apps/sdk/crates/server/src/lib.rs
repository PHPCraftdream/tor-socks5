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

#[path = "server/auth_controls/registry_refresh.rs"]
mod user_registry_refresh;

#[path = "server/egress/upstream.rs"]
mod upstream;

pub use api::{
    DnsStartupPolicy, PtBinary, Server, ServerBuilder, ServerError, ServerHandle, ServerMetrics,
    ServerStage, ServerStatus,
};
pub use config::Config;
