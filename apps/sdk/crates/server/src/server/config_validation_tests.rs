use super::*;
use crate::validation::{self, UpstreamOverrides};

fn with_overrides(address: Option<&str>) -> UpstreamOverrides<'_> {
    UpstreamOverrides {
        address,
        ..UpstreamOverrides::default()
    }
}

async fn run_phase_validate(
    cfg: Config,
    upstream_addr: Option<&str>,
    require_auth_for_non_loopback: bool,
) -> Result<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor-socks5.ktav");
    std::fs::write(&config_path, "listen: 127.0.0.1:1080\n").expect("seed config");
    let mut set_stage = |_stage: crate::api::ServerStage| {};
    let mut on_ready = |_: crate::api::Ready| {};
    let writer_started = std::sync::atomic::AtomicBool::new(false);
    let mut shutdown = std::pin::pin!(std::future::pending::<()>());
    let (dns_tx, dns_rx) = tokio::sync::watch::channel(Vec::new());
    let mut ctx = RunContext {
        handler_guard: None,
        registry_guard: None,
        producer_guard: None,
        egress: None,
        binding: None,
        metrics: None,
        dns_tx: Some(dns_tx),
        dns_rx,
        actual_addresses: Vec::new(),
        auth_state: None,
        owner_template: None,
        pre_socks: None,
        post_socks: None,
        pre_scopes_live: Arc::new(route_pool::ScopeMap::new()),
        post_pools_live: Arc::new(PostPools::new()),
        obs_sink: tor_socks5_runtime::arti_observability::ObservationSink::new(),
        upstream_addr: upstream_addr.map(str::to_owned),
        upstream_user: None,
        upstream_pass: None,
        no_upstream: false,
        pt_binary: torch_pt_binary(),
        dns_startup_policy: crate::api::DnsStartupPolicy::Background,
        require_auth_for_non_loopback,
        hooks: None,
        cfg,
        config_path,
        set_stage: &mut set_stage,
        on_ready: &mut on_ready,
        writer_started: &writer_started,
        startup_cancellation: CancellationToken::new(),
        cancelled: false,
        accept_loop_exited: false,
        shutdown: shutdown.as_mut(),
    };
    phase_validate(&mut ctx).await
}

fn torch_pt_binary() -> tor_socks5_runtime::pt::PtBinary {
    tor_socks5_runtime::pt::PtBinary::Environment
}

fn bad_config_cases() -> Vec<(String, Config, Option<&'static str>)> {
    let mut cases = Vec::new();
    for value in [8u32, 5000] {
        let mut cfg = Config::default();
        cfg.security.max_connections = value;
        cases.push((format!("max_connections {value}"), cfg, None));
    }
    let non_loopback = Config {
        listen: vec!["0.0.0.0:1080".into()],
        ..Default::default()
    };
    cases.push(("non-loopback without users".into(), non_loopback, None));
    let mut missing_users = Config::default();
    missing_users.auth.users_file = "missing-users.ktav".into();
    cases.push(("configured missing users file".into(), missing_users, None));
    let empty_listen = Config {
        listen: Vec::new(),
        ..Default::default()
    };
    cases.push(("empty listen".into(), empty_listen, None));
    let mut bad_config_upstream = Config::default();
    bad_config_upstream.upstream.enabled = true;
    bad_config_upstream.upstream.address = "not-a-host-port".into();
    cases.push((
        "broken upstream in config".into(),
        bad_config_upstream,
        None,
    ));
    cases.push((
        "broken upstream override".into(),
        Config::default(),
        Some("not-a-host-port"),
    ));
    let mut dns_with_upstream = Config::default();
    dns_with_upstream.dns_server.enabled = true;
    cases.push((
        "dns listener with upstream override".into(),
        dns_with_upstream,
        Some("127.0.0.1:9050"),
    ));
    cases
}

#[test]
fn shared_validation_refuses_bad_configs_and_accepts_a_good_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tor-socks5.ktav");
    let users = UsersConfig::default();
    let pt = torch_pt_binary();
    let good = Config::default();
    assert!(validation::validate(
        &good,
        &users,
        &path,
        UpstreamOverrides::default(),
        true,
        &pt
    )
    .is_ok());
    assert!(crate::validate_config_route_pools(&good, &users, &path, &pt).is_ok());
    assert!(crate::validate_startup_config(
        &good,
        &users,
        &path,
        UpstreamOverrides::default(),
        true,
        &pt
    )
    .is_ok());
    for (name, cfg, upstream) in bad_config_cases() {
        let overrides = with_overrides(upstream);
        assert!(
            validation::validate(&cfg, &users, &path, overrides, true, &pt).is_err(),
            "{name}: shared validation"
        );
        if upstream.is_none() {
            assert!(
                crate::validate_config_route_pools(&cfg, &users, &path, &pt).is_err(),
                "{name}: CLI hook"
            );
        }
        assert!(
            crate::validate_startup_config(&cfg, &users, &path, overrides, true, &pt).is_err(),
            "{name}: startup config"
        );
    }
}

#[tokio::test]
async fn phase_validate_refuses_bad_configs_and_accepts_a_good_one() {
    assert!(run_phase_validate(Config::default(), None, true)
        .await
        .is_ok());
    for (name, cfg, upstream) in bad_config_cases() {
        assert!(
            run_phase_validate(cfg, upstream, true).await.is_err(),
            "{name}: phase_validate"
        );
    }
}

#[tokio::test]
async fn require_auth_for_non_loopback_switch_is_honoured() {
    let cfg = Config {
        listen: vec!["0.0.0.0:1080".into()],
        ..Default::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tor-socks5.ktav");
    let users = UsersConfig::default();
    let pt = torch_pt_binary();
    assert!(crate::validate_startup_config(
        &cfg,
        &users,
        &path,
        UpstreamOverrides::default(),
        true,
        &pt
    )
    .is_err());
    assert!(crate::validate_startup_config(
        &cfg,
        &users,
        &path,
        UpstreamOverrides::default(),
        false,
        &pt
    )
    .is_ok());
    assert!(run_phase_validate(cfg.clone(), None, true).await.is_err());
    assert!(run_phase_validate(cfg, None, false).await.is_ok());
}

fn dns_exposure_config(listen: &[&str], allowed_clients: Option<&str>) -> Config {
    let mut cfg = Config::default();
    cfg.dns_server.enabled = true;
    cfg.dns_server.listen = listen.iter().map(|addr| (*addr).to_owned()).collect();
    if let Some(allowed) = allowed_clients {
        cfg.dns_server.client_access.allowed_clients =
            allowed.parse().expect("valid allowed_clients");
    }
    cfg
}

fn dns_exposure_cases() -> Vec<(&'static str, Config, bool)> {
    vec![
        (
            "loopback IPv4 DNS listener with default wildcard ACL",
            dns_exposure_config(&["127.0.0.1:15353"], None),
            false,
        ),
        (
            "loopback IPv6 DNS listener with default wildcard ACL",
            dns_exposure_config(&["[::1]:15353"], None),
            false,
        ),
        (
            "external DNS listener with restricted client list",
            dns_exposure_config(&["0.0.0.0:53"], Some("192.0.2.*")),
            false,
        ),
        (
            "external IPv4 DNS listener with explicit wildcard ACL",
            dns_exposure_config(&["0.0.0.0:53"], Some("*")),
            true,
        ),
        (
            "external IPv4 DNS listener with equivalent wildcard mask ACL",
            dns_exposure_config(&["0.0.0.0:53"], Some("*.*.*.*")),
            true,
        ),
        (
            "external IPv4 DNS listener with default wildcard ACL",
            dns_exposure_config(&["0.0.0.0:53"], None),
            true,
        ),
        (
            "external IPv6 DNS listener with default wildcard ACL",
            dns_exposure_config(&["[::]:53"], None),
            true,
        ),
        (
            "disabled DNS server with external listener and default wildcard ACL",
            {
                let mut cfg = dns_exposure_config(&["0.0.0.0:53"], None);
                cfg.dns_server.enabled = false;
                cfg
            },
            false,
        ),
    ]
}

fn assert_dns_exposure_outcome(name: &str, label: &str, result: Result<()>, expect_err: bool) {
    if expect_err {
        let err = result.expect_err(&format!("{name}: {label} should reject"));
        let message = err.to_string();
        assert!(
            message.contains("dns_server.client_access.allowed_clients"),
            "{name}: {label} message should mention dns_server.client_access.allowed_clients: {message}"
        );
        assert!(
            message.contains("dns_server.listen"),
            "{name}: {label} message should mention dns_server.listen: {message}"
        );
    } else if let Err(err) = result {
        panic!("{name}: {label} should accept: {err}");
    }
}

#[test]
fn dns_exposure_validation_matches_policy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("tor-socks5.ktav");
    let users = UsersConfig::default();
    let pt = torch_pt_binary();
    for (name, cfg, expect_err) in dns_exposure_cases() {
        let shared =
            validation::validate(&cfg, &users, &path, UpstreamOverrides::default(), true, &pt)
                .map(|_| ());
        assert_dns_exposure_outcome(name, "validation::validate", shared, expect_err);
        let startup = crate::validate_startup_config(
            &cfg,
            &users,
            &path,
            UpstreamOverrides::default(),
            true,
            &pt,
        );
        assert_dns_exposure_outcome(name, "validate_startup_config", startup, expect_err);
    }
}

#[tokio::test]
async fn phase_validate_enforces_dns_exposure_policy() {
    for (name, cfg, expect_err) in dns_exposure_cases() {
        let result = run_phase_validate(cfg, None, true).await;
        assert_dns_exposure_outcome(name, "phase_validate", result, expect_err);
    }
}
