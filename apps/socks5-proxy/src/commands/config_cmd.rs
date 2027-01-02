//! `tor-socks5 config ...`: maintenance of the config files themselves.

use std::path::Path;

use anyhow::{ensure, Result};
use clap::Subcommand;

use crate::config::{migrate_config, Config, MigrationOutcome};

#[derive(Subcommand)]
pub(crate) enum ConfigAction {
    /// Convert a config written in the old layout to the current one: the
    /// `bridges` section moves into `<name>.bridges.ktav` and
    /// `dns_server.overrides[].pattern` becomes `patterns: [..]`. Stop the
    /// service first; the old file is kept as `<name>.ktav.bak-N`. A config
    /// that is already current is left untouched.
    Migrate,
    /// Validate the configuration as the server does at startup: listener
    /// list, connection limits, upstream resolution, auth exposure, owner
    /// routes and route/account compatibility. This checks configuration only
    /// — it does not contact Tor, bridges, or the network.
    Check,
}

/// `config <action>` as dispatched from the command line: the check sees the
/// same upstream overrides the server would start with.
pub(crate) fn run_cli(cli: &crate::cli::Cli, action: &ConfigAction) -> Result<()> {
    run(action, cli.config.as_deref(), cli.upstream_overrides())
}

pub(crate) fn run(
    action: &ConfigAction,
    config_override: Option<&Path>,
    overrides: tor_socks5_server::UpstreamOverrides<'_>,
) -> Result<()> {
    match action {
        ConfigAction::Migrate => migrate(config_override),
        ConfigAction::Check => check(config_override, overrides),
    }
}

pub(crate) fn validate_file(
    config_override: Option<&Path>,
    overrides: tor_socks5_server::UpstreamOverrides<'_>,
) -> Result<std::path::PathBuf> {
    let path = Config::resolve_path(config_override);
    tor_socks5_server::validate_config_file(
        &path,
        overrides,
        true,
        &tor_socks5_server::PtBinary::Environment,
    )?;
    Ok(path)
}

fn check(
    config_override: Option<&Path>,
    overrides: tor_socks5_server::UpstreamOverrides<'_>,
) -> Result<()> {
    let path = validate_file(config_override, overrides)?;
    println!("{}: configuration is valid", path.display());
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

#[cfg(test)]
mod tests {
    use super::*;
    use tor_socks5_server::UpstreamOverrides;

    #[test]
    fn validate_file_refuses_bad_configs_and_accepts_good_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tor-socks5.ktav");
        let defaults = UpstreamOverrides::default();

        std::fs::write(&path, "listen: 127.0.0.1:1080\n").expect("write good config");
        assert!(validate_file(Some(&path), defaults).is_ok());

        for (name, body) in [
            ("max_connections 8", "security.max_connections: 8\n"),
            ("max_connections 5000", "security.max_connections: 5000\n"),
            ("non-loopback without users", "listen: 0.0.0.0:1080\n"),
            ("missing users file", "auth.users_file: missing.ktav\n"),
            ("empty listen", "listen: []\n"),
        ] {
            std::fs::write(&path, body).expect("write bad config");
            assert!(
                validate_file(Some(&path), defaults).is_err(),
                "{name}: must be refused"
            );
        }

        std::fs::write(&path, "listen: 127.0.0.1:1080\n").expect("write good config");
        let broken = UpstreamOverrides {
            address: Some("not-a-host-port"),
            ..UpstreamOverrides::default()
        };
        assert!(validate_file(Some(&path), broken).is_err());

        let missing = dir.path().join("absent.ktav");
        assert!(validate_file(Some(&missing), defaults).is_err());
    }

    #[test]
    fn config_check_uses_cli_upstream_overrides() {
        use clap::Parser;

        use crate::cli::Cli;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tor-socks5.ktav");
        let path_str = path.to_str().expect("config path is UTF-8");

        let check = |args: &[&str]| -> Result<()> {
            let cli = Cli::try_parse_from(args).expect("arguments parse");
            run_cli(&cli, &ConfigAction::Check)
        };

        std::fs::write(&path, "listen: 127.0.0.1:1080\n").expect("write good config");
        // A malformed --upstream is refused by `config check`, as at startup.
        assert!(check(&[
            "tor-socks5",
            "--config",
            path_str,
            "--upstream",
            "not-a-host-port",
            "config",
            "check",
        ])
        .is_err());
        // Without --upstream the same config is valid.
        assert!(check(&["tor-socks5", "--config", path_str, "config", "check"]).is_ok());

        // dns_server.enabled + a CLI --upstream conflicts exactly as at start.
        std::fs::write(&path, "listen: 127.0.0.1:1080\ndns_server.enabled: true\n")
            .expect("write dns config");
        assert!(check(&[
            "tor-socks5",
            "--config",
            path_str,
            "--upstream",
            "127.0.0.1:9050",
            "config",
            "check",
        ])
        .is_err());
        assert!(check(&["tor-socks5", "--config", path_str, "config", "check"]).is_ok());
    }
}
