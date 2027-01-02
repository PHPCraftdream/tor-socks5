#[derive(Clone, Default)]
pub(crate) struct LaunchOverrides {
    addr: Option<String>,
    user: Option<String>,
    pass: Option<String>,
    no_upstream: bool,
}

/// Resolve the users-registry path exactly as server startup does (SDK
/// `phase_validate`): the configured `auth.users_file` anchored at the main
/// config when set, else the sibling `<stem>.users.ktav` default. Shared so
/// mcp-jack CRUD and prospective checks target the same file.
pub(super) fn startup_users_path(
    config_path: &std::path::Path,
    cfg: &crate::config::Config,
) -> std::path::PathBuf {
    tor_socks5::auth::UsersConfig::resolve_configured_path(config_path, &cfg.auth.users_file)
}

impl LaunchOverrides {
    pub(crate) fn new(
        addr: Option<String>,
        user: Option<String>,
        pass: Option<String>,
        no_upstream: bool,
    ) -> Self {
        Self {
            addr,
            user,
            pass,
            no_upstream,
        }
    }

    pub(super) fn validate(
        &self,
        cfg: &crate::config::Config,
        users: &tor_socks5::auth::UsersConfig,
        path: &std::path::Path,
    ) -> anyhow::Result<()> {
        tor_socks5_server::validate_startup_config(
            cfg,
            users,
            path,
            tor_socks5_server::UpstreamOverrides {
                address: self.addr.as_deref(),
                user: self.user.as_deref(),
                pass: self.pass.as_deref(),
                no_upstream: self.no_upstream,
            },
            true,
            &tor_socks5_server::PtBinary::Environment,
        )
    }
}

/// Whether the saved configuration would start, with the validation of a
/// start. Names what a running process cannot take over.
pub(super) fn check_saved(
    path: &std::path::Path,
    active_log: &crate::config::LogConfig,
    args: serde_json::Value,
    launch: &LaunchOverrides,
) -> Result<serde_json::Value, &'static str> {
    const UNREADABLE: &str = "The saved configuration cannot be read; nothing was applied";

    if args.as_object().is_none_or(|fields| !fields.is_empty()) {
        return Err("Unexpected arguments");
    }
    if !path.exists() {
        return Err(UNREADABLE);
    }
    let cfg = crate::config::Config::load_with_override(Some(path))
        .map_err(|_| UNREADABLE)?
        .into_config();
    let users = tor_socks5_server::load_users(path, &cfg).map_err(|_| UNREADABLE)?;
    launch
        .validate(&cfg, &users, path)
        .map_err(|_| "The saved configuration is not valid; nothing was applied")?;
    // Logging is set up once per process; compare against the log config
    // the process actually started with, not the per-attempt startup config.
    let log = |cfg: &crate::config::Config| serde_json::to_value(&cfg.log).ok();
    let active_log = serde_json::to_value(active_log).ok();
    let needs_restart: &[&str] = if log(&cfg) == active_log {
        &[]
    } else {
        &["log"]
    };
    Ok(serde_json::json!({
        "success": true,
        "applying": true,
        "needs_process_restart": needs_restart,
    }))
}

#[cfg(test)]
mod tests {
    use super::LaunchOverrides;

    #[test]
    fn dns_server_conflicts_with_cli_upstream_override() {
        let mut cfg = crate::config::Config::default();
        cfg.dns_server.enabled = true;
        let users = tor_socks5::auth::UsersConfig::default();
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.ktav");

        LaunchOverrides::default()
            .validate(&cfg, &users, &path)
            .expect("no upstream override with the default config validates");

        let err = LaunchOverrides::new(Some("127.0.0.1:9050".into()), None, None, false)
            .validate(&cfg, &users, &path)
            .expect_err("CLI upstream override conflicts with the DNS listener");
        assert!(
            err.to_string()
                .contains("dns_server.enabled requires Tor egress"),
            "unexpected error: {err:#}"
        );

        LaunchOverrides::new(Some("127.0.0.1:9050".into()), None, None, true)
            .validate(&cfg, &users, &path)
            .expect("no_upstream forces Tor egress, lifting the DNS conflict");
    }

    #[test]
    fn user_set_pool_dispatch_reaches_launch_overrides() {
        use serde_json::json;
        use tempfile::tempdir;

        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        std::fs::write(&path, "listen: 127.0.0.1:1080\n").expect("write config");

        let registry =
            tor_socks5::auth::Registry::new(tor_socks5::auth::UsersConfig::resolve_path(&path));
        registry
            .add_init(tor_socks5::auth::NewUser {
                name: "operator".into(),
                ..Default::default()
            })
            .expect("seed operator");

        let users_path = tor_socks5::auth::UsersConfig::resolve_path(&path);
        let args = json!({"name":"operator","hop":"post","values":["127.0.0.1:1080"]});
        let cli_override = LaunchOverrides::new(Some("127.0.0.1:9050".into()), None, None, false);
        let before = std::fs::read(&users_path).expect("read users file");

        assert!(matches!(
            super::super::run(
                &path,
                &crate::config::Config::default(),
                &crate::config::LogConfig::default(),
                super::super::Action::UserSetPool,
                args.clone(),
                "127.0.0.1:8181".parse().expect("socket addr"),
                &cli_override,
            ),
            Err("Change would make the startup configuration invalid")
        ));

        assert_eq!(std::fs::read(&users_path).unwrap(), before);

        super::super::run(
            &path,
            &crate::config::Config::default(),
            &crate::config::LogConfig::default(),
            super::super::Action::UserSetPool,
            args,
            "127.0.0.1:8181".parse().expect("socket addr"),
            &LaunchOverrides::default(),
        )
        .expect("default overrides keep Tor egress, pool write succeeds");

        let after = std::fs::read(&users_path).expect("read users file");
        assert_ne!(before, after, "pool write must change the registry");
        assert!(matches!(
            registry
                .load()
                .expect("load")
                .find("operator")
                .expect("operator present")
                .post_proxies,
            Some(tor_socks5::acl::PoolOverride::Pool(_))
        ));
    }
}
