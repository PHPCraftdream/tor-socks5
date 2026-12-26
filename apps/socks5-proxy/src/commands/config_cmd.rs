//! `tor-socks5 config ...`: maintenance of the config files themselves.

use std::path::Path;

use anyhow::{ensure, Context, Result};
use clap::Subcommand;

use tor_socks5::auth::UsersConfig;

use crate::config::{migrate_config, Config, MigrationOutcome};

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Convert a config written in the old layout to the current one: the
    /// `bridges` section moves into `<name>.bridges.ktav` and
    /// `dns_server.overrides[].pattern` becomes `patterns: [..]`. Stop the
    /// service first; the old file is kept as `<name>.ktav.bak-N`. A config
    /// that is already current is left untouched.
    Migrate,
    /// Validate the route/pool configuration of the config file: distinct
    /// pool scopes and per-endpoint capacity, exactly as the server checks
    /// them at startup. This checks configuration only — it does not
    /// contact Tor, bridges, or the network.
    Check,
}

pub(crate) fn run(action: ConfigAction, config_override: Option<&Path>) -> Result<()> {
    match action {
        ConfigAction::Migrate => migrate(config_override),
        ConfigAction::Check => check(config_override),
    }
}

fn check(config_override: Option<&Path>) -> Result<()> {
    let path = Config::resolve_path(config_override);
    ensure!(
        path.exists(),
        "config {} not found (pass --config <path>)",
        path.display()
    );
    let loaded = Config::load_with_override(Some(&path))?;
    let cfg = loaded.into_config();
    // Same registry load as startup (phase 2): only read the users file when
    // auth is enabled; a disabled auth section behaves like an empty registry.
    let users = if cfg.auth.enabled {
        UsersConfig::load(&UsersConfig::resolve_configured_path(
            &path,
            &cfg.auth.users_file,
        ))
        .context("loading users registry")?
    } else {
        UsersConfig::default()
    };
    // Same owner-aware validation as startup (phase 2): the actual config
    // path and the CLI's default `PtBinary::Environment` policy, so the
    // restricted owner template is checked exactly like at startup. The hook
    // also applies the startup auth-exposure guard with the CLI's
    // `require_auth_for_non_loopback = true`.
    tor_socks5_server::validate_config_route_pools(
        &cfg,
        &users,
        &path,
        &tor_socks5_server::PtBinary::Environment,
    )?;
    println!("{}: route configuration is valid", path.display());
    Ok(())
}

fn migrate(config_override: Option<&Path>) -> Result<()> {
    let path = Config::resolve_path(config_override);
    ensure!(
        path.exists(),
        "config {} not found; nothing to migrate (pass --config <path>)",
        path.display()
    );
    match migrate_config(&path)? {
        MigrationOutcome::AlreadyCurrent => {
            println!(
                "{}: already in the current layout, nothing to do",
                path.display()
            );
        }
        MigrationOutcome::Migrated(report) => {
            println!("migrated {}", path.display());
            println!("  old config kept as {}", report.backup.display());
            if let Some(file) = &report.bridges_file {
                println!(
                    "  bridge pool moved to {} ({} lines, {} sources)",
                    file.display(),
                    report.bridge_lines,
                    report.bridge_sources
                );
            }
            if let Some(file) = &report.onion_file {
                println!(
                    "  onion services moved to {} ({} services; their keys are added at the first start)",
                    file.display(),
                    report.onion_services
                );
            }
            if report.masks_converted > 0 {
                println!(
                    "  dns_server.overrides: {} `pattern` key(s) rewritten as `patterns`",
                    report.masks_converted
                );
            }
        }
    }
    Ok(())
}
