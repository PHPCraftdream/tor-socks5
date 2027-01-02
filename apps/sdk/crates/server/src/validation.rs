//! One startup validation shared by the real server start (`phase_validate`),
//! `config check`, the pre-`restart` check, mcp-jack writes and `config_apply`.

use std::path::Path;

use anyhow::{bail, Context, Result};
use auth::UsersConfig;
use tor_socks5_runtime::pt::PtBinary;

use crate::config::Config;
use crate::upstream::{self, Upstream};

/// Command-line upstream overrides resolved like the server's own start path.
/// Default: no overrides, the upstream comes from the config.
#[derive(Clone, Copy, Default)]
pub struct UpstreamOverrides<'a> {
    /// `--upstream HOST:PORT`.
    pub address: Option<&'a str>,
    /// `--upstream-user`.
    pub user: Option<&'a str>,
    /// `--upstream-pass`.
    pub pass: Option<&'a str>,
    /// `--no-upstream`: forces Tor egress even when the config enables one.
    pub no_upstream: bool,
}

/// Load the users registry exactly as startup does: only when auth is enabled;
/// a missing file is an empty registry (which the exposure guard rejects when
/// `auth.users_file` is configured).
pub fn load_users(config_path: &Path, cfg: &Config) -> Result<UsersConfig> {
    if cfg.auth.enabled {
        UsersConfig::load(&UsersConfig::resolve_configured_path(
            config_path,
            &cfg.auth.users_file,
        ))
        .context("loading users registry")
    } else {
        Ok(UsersConfig::default())
    }
}

/// Validate a configuration exactly as the server does before binding.
///
/// Runs every startup check in one place — the `security.max_connections`
/// range, a non-empty listener list, upstream resolution (config plus
/// overrides), the non-loopback auth exposure guard (selected by
/// `require_auth_for_non_loopback` for SDK embedders), the non-loopback DNS
/// exposure guard (an external `dns_server.listen` requires a restricted
/// `dns_server.client_access.allowed_clients`), owner routing and the
/// route/account rules — and returns the resolved upstream egress.
pub(crate) fn validate(
    cfg: &Config,
    users: &UsersConfig,
    config_path: &Path,
    overrides: UpstreamOverrides<'_>,
    require_auth_for_non_loopback: bool,
    pt: &PtBinary,
) -> Result<Option<Upstream>> {
    if !(proxy_config::SecurityConfig::MIN_MAX_CONNECTIONS
        ..=proxy_config::SecurityConfig::MAX_MAX_CONNECTIONS)
        .contains(&cfg.security.max_connections)
    {
        bail!("security.max_connections must be between 16 and 4096");
    }
    if cfg.listen.is_empty() {
        bail!("no listen address");
    }
    let upstream = upstream::pick_upstream(
        &cfg.upstream,
        overrides.address,
        overrides.user,
        overrides.pass,
        overrides.no_upstream,
    )?;
    validate_auth_exposure(cfg, require_auth_for_non_loopback, users.users.is_empty())?;
    validate_dns_exposure(cfg)?;
    tor_socks5_runtime::tor_setup::validate_owner_routes(cfg, users, config_path, pt)?;
    crate::route::validate_route_configuration(cfg, users, upstream.is_some())?;
    Ok(upstream)
}

/// Validate a loaded configuration as a start would, with the given users
/// registry.
///
/// # Errors
///
/// Returns an error describing the first failing startup check.
pub fn validate_startup_config(
    cfg: &Config,
    users: &UsersConfig,
    config_path: &Path,
    overrides: UpstreamOverrides<'_>,
    require_auth_for_non_loopback: bool,
    pt: &PtBinary,
) -> Result<()> {
    validate(
        cfg,
        users,
        config_path,
        overrides,
        require_auth_for_non_loopback,
        pt,
    )
    .map(|_| ())
}

/// Validate the configuration file at `path` as a start would: load it through
/// the startup load path, load its users registry and run the shared checks.
///
/// # Errors
///
/// Returns an error when the file is missing or does not load, or when any
/// startup check fails.
pub fn validate_config_file(
    path: &Path,
    overrides: UpstreamOverrides<'_>,
    require_auth_for_non_loopback: bool,
    pt: &PtBinary,
) -> Result<()> {
    anyhow::ensure!(
        path.exists(),
        "config {} not found (pass --config <path>)",
        path.display()
    );
    let cfg = Config::load_with_override(Some(path))?.into_config();
    let users = load_users(path, &cfg)?;
    validate_startup_config(
        &cfg,
        &users,
        path,
        overrides,
        require_auth_for_non_loopback,
        pt,
    )
}

pub(crate) fn validate_auth_exposure(
    cfg: &Config,
    required: bool,
    registry_empty: bool,
) -> Result<()> {
    if cfg.auth.enabled && !cfg.auth.users_file.is_empty() && registry_empty {
        bail!("configured auth.users_file is missing or empty; provision at least one user or clear auth.users_file");
    }
    if required
        && registry_empty
        && !cfg.auth.allow_anonymous_non_loopback
        && cfg.listen.iter().any(|addr| !is_loopback_listener(addr))
    {
        bail!("non-loopback SOCKS5 listener requires at least one user; add a user or explicitly set auth.allow_anonymous_non_loopback: true");
    }
    Ok(())
}

/// Reject a non-loopback DNS listener whose client ACL allows every peer.
///
/// A disabled DNS server is never checked. An external `dns_server.listen`
/// with an unrestricted `dns_server.client_access.allowed_clients` (`*`, the
/// default) would expose an open DNS resolver, so it needs an explicit client
/// allow-list or a loopback bind address.
pub(crate) fn validate_dns_exposure(cfg: &Config) -> Result<()> {
    if !cfg.dns_server.enabled {
        return Ok(());
    }
    let external_listener = cfg
        .dns_server
        .listen
        .iter()
        .any(|addr| !is_loopback_listener(addr));
    let unrestricted_clients = cfg
        .dns_server
        .client_access
        .allowed_clients
        .is_unrestricted();
    if external_listener && unrestricted_clients {
        bail!("non-loopback DNS listener requires a restricted dns_server.client_access.allowed_clients list (not '*'); bind dns_server.listen to a loopback address or list the allowed client IPs/networks");
    }
    Ok(())
}

pub(crate) fn is_loopback_listener(address: &str) -> bool {
    use std::net::SocketAddr;
    address
        .parse::<SocketAddr>()
        .is_ok_and(|socket| socket.ip().to_canonical().is_loopback())
}
