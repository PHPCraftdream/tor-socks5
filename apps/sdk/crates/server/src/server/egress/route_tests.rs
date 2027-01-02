use super::{
    resolve_account_route, resolve_admitted_route, select_post_route, validate_account_routes,
    validate_post_compatibility, validate_pre_capacity, AdmittedRoute,
};
use auth::{User, UsersConfig};
use proxy_config::{PoolOverride, ProxyPool, Socks5Endpoint};

const CONFIG_PATH: &str = "tor-socks5.ktav";

fn cli_hook(cfg: &crate::config::Config, users: &UsersConfig) -> anyhow::Result<()> {
    crate::validate_config_route_pools(
        cfg,
        users,
        std::path::Path::new(CONFIG_PATH),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
}

fn pool(value: &str) -> ProxyPool {
    value.parse::<Socks5Endpoint>().unwrap().into()
}

fn pool_of(values: &[&str]) -> ProxyPool {
    ProxyPool::new(values.iter().map(|value| value.parse().unwrap()).collect()).unwrap()
}

fn global_pool() -> ProxyPool {
    pool("127.0.0.1:1080")
}

fn endpoint() -> PoolOverride {
    PoolOverride::Pool(global_pool())
}

fn user(
    is_enabled: bool,
    pre_proxies: Option<PoolOverride>,
    post_proxies: Option<PoolOverride>,
) -> User {
    User {
        name: "test".to_string(),
        hash: "unused".to_string(),
        is_enabled,
        allowed_onion: false,
        allowed_clients: None,
        pre_proxies,
        post_proxies,
    }
}

/// The public startup hook mirrors the startup guards, offline (no network).
#[test]
fn shared_route_configuration_validation_rejects_incompatible_combinations() {
    let global = global_pool();
    let users = UsersConfig {
        users: vec![user(true, None, None)],
    };
    let mut cfg = proxy_config::Config::default();
    assert!(cli_hook(&cfg, &users).is_ok());

    // Глобальный pre + включённый onion-сервис.
    cfg.pre_proxies = Some(global.clone());
    cfg.onion_services.push(proxy_config::OnionServiceEntry {
        nickname: "web".into(),
        enabled: true,
        address: None,
        key: None,
        circuit_hops: 4,
        bridge_group: None,
        bridges: None,
        ports: vec![],
    });
    assert!(cli_hook(&cfg, &users).is_err());
    cfg.onion_services[0].enabled = false;
    assert!(cli_hook(&cfg, &users).is_ok());
    cfg.pre_proxies = None;

    // Глобальный post + DNS-слушатель.
    cfg.post_proxies = Some(global.clone());
    cfg.dns_server.enabled = true;
    assert!(cli_hook(&cfg, &users).is_err());
    cfg.post_proxies = None;
    assert!(cli_hook(&cfg, &users).is_ok());

    cfg.upstream.enabled = true;
    cfg.upstream.address = "127.0.0.1:1080".to_string();

    // upstream + глобальный post.
    cfg.post_proxies = Some(global);
    cfg.dns_server.enabled = false;
    assert!(cli_hook(&cfg, &users).is_err());
    cfg.post_proxies = None;

    // upstream + DNS-слушатель, даже без пулов.
    cfg.dns_server.enabled = true;
    assert!(cli_hook(&cfg, &users).is_err());
    cfg.dns_server.enabled = false;

    // Включённый upstream без адреса.
    cfg.upstream.address = String::new();
    assert!(cli_hook(&cfg, &users).is_err());

    // Корректный адрес из конфига на диске.
    cfg.upstream.address = "127.0.0.1:1080".to_string();
    assert!(cli_hook(&cfg, &users).is_ok());
}

/// The CLI hook is owner-aware: an enabled account with its own pre pool (no
/// global pre) goes through the restricted owner template, so
/// `bridges.use_seeds = true` is rejected offline with the startup error; the
/// same route with seeds disabled is unaffected.
///
/// ROLLBACK THAT FAILS THIS: dropping the `validate_owner_routes` call from
/// `validate_config_route_pools` turns both assertions green again.
#[test]
fn cli_hook_owner_validation_rejects_seeds_for_account_pre_pool() {
    let users = UsersConfig {
        users: vec![user(true, Some(endpoint()), None)],
    };
    let mut cfg = crate::config::Config::default();
    cfg.bridges.auto_fetch = false;
    cfg.warm_pool.enabled = false;
    cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
    cfg.bridges.use_seeds = true;
    let error = cli_hook(&cfg, &users).unwrap_err();
    assert!(error.to_string().contains("bridges.use_seeds"), "{error}");

    // Unaffected route: the same account pre pool without seeds validates.
    cfg.bridges.use_seeds = false;
    assert!(cli_hook(&cfg, &users).is_ok());
}

/// The CLI hook carries the startup auth-exposure guard with the CLI startup
/// setting `require_auth_for_non_loopback = true` (issue #747): a configured
/// but missing/empty registry is rejected, disabled auth with an empty
/// registry stays valid on the default loopback listener, and an anonymous
/// non-loopback listener is rejected unless `allow_anonymous_non_loopback`.
///
/// ROLLBACK THAT FAILS THIS: dropping the `validate_auth_exposure` call from
/// `validate_config_route_pools` turns every assertion below green again.
#[test]
fn cli_hook_enforces_startup_auth_exposure_with_required_flag() {
    let empty = UsersConfig { users: vec![] };
    let mut cfg = crate::config::Config::default();

    // Configured users_file that resolves to a missing/empty registry.
    cfg.auth.users_file = "users.ktav".to_string();
    let error = cli_hook(&cfg, &empty).unwrap_err();
    assert!(error.to_string().contains("auth.users_file"), "{error}");

    // The same registry passes once it holds a user.
    assert!(cli_hook(
        &cfg,
        &UsersConfig {
            users: vec![user(true, None, None)]
        }
    )
    .is_ok());

    // Disabled auth with no configured registry: anonymous loopback is fine.
    cfg.auth.enabled = false;
    cfg.auth.users_file = String::new();
    assert!(cli_hook(&cfg, &UsersConfig::default()).is_ok());

    // Anonymous non-loopback listener is rejected; explicit opt-in passes.
    cfg.auth.enabled = true;
    cfg.listen = vec!["0.0.0.0:1080".to_string()];
    let error = cli_hook(&cfg, &empty).unwrap_err();
    assert!(error.to_string().contains("non-loopback"), "{error}");
    cfg.auth.allow_anonymous_non_loopback = true;
    assert!(cli_hook(&cfg, &empty).is_ok());
}

#[test]
fn account_validation_does_not_replace_global_startup_guard() {
    let global = global_pool();
    let mut init = user(true, None, Some(PoolOverride::Disabled));
    init.hash = auth::INIT_SENTINEL.to_owned();
    let users = UsersConfig { users: vec![init] };
    // Проверка аккаунтов отдельно; глобальный guard всё равно запрещает запуск.
    assert!(validate_account_routes(&users, None, Some(&global), true, false).is_ok());
    assert!(validate_account_routes(&users, None, Some(&global), false, true).is_ok());
    assert!(validate_post_compatibility(true, true, false).is_err());
    assert!(validate_post_compatibility(true, false, true).is_err());
    let users = UsersConfig {
        users: vec![user(true, None, Some(endpoint()))],
    };
    assert!(validate_account_routes(&users, None, None, true, false).is_err());
    assert!(validate_account_routes(&users, None, None, false, true).is_err());
    let users = UsersConfig {
        users: vec![user(false, Some(endpoint()), Some(endpoint()))],
    };
    assert!(validate_account_routes(&users, None, None, true, true).is_ok());
}

#[test]
fn account_routes_resolve_independently_and_fail_closed() {
    let global = global_pool();
    let replacement_pool = pool("127.0.0.1:1081|alice:secret");
    let replacement = PoolOverride::Pool(replacement_pool.clone());
    let disabled = PoolOverride::Disabled;
    let cases = [
        (None, Some(global.clone())),
        (Some(&disabled), None),
        (Some(&replacement), Some(replacement_pool.clone())),
    ];
    for (account, expected) in cases {
        let route =
            resolve_account_route(Some(&global), Some(&global), account, None, false, false)
                .unwrap();
        assert_eq!(route.pre, expected);
        assert_eq!(route.post, Some(global.clone()));
        let route =
            resolve_account_route(Some(&global), Some(&global), None, account, false, false)
                .unwrap();
        assert_eq!(route.pre, Some(global.clone()));
        assert_eq!(route.post, expected);
    }
    let route = resolve_account_route(
        None,
        None,
        Some(&replacement),
        Some(&replacement),
        false,
        false,
    )
    .unwrap();
    assert_eq!(
        route,
        AdmittedRoute {
            pre: Some(replacement_pool.clone()),
            post: Some(replacement_pool)
        }
    );
    for (dns, upstream) in [(true, false), (false, true)] {
        assert!(
            resolve_account_route(None, None, Some(&replacement), None, dns, upstream).is_err()
        );
        assert!(
            resolve_account_route(None, None, None, Some(&replacement), dns, upstream).is_err()
        );
        assert!(
            resolve_account_route(None, None, Some(&disabled), Some(&disabled), dns, upstream)
                .is_ok()
        );
    }
    assert!(
        resolve_account_route(Some(&global), None, Some(&disabled), None, false, true).is_err()
    );
    assert!(resolve_account_route(Some(&global), None, Some(&disabled), None, true, false).is_ok());
}

#[test]
fn route_snapshot_preserves_replaced_credentials() {
    let global = pool("127.0.0.1:1080|alice:secret");
    for value in [
        "127.0.0.1:1081|alice:secret",
        "127.0.0.1:1080|bob:secret",
        "127.0.0.1:1080|alice:other",
        "127.0.0.1:1080",
    ] {
        let account = PoolOverride::Pool(pool(value));
        let route = resolve_account_route(
            Some(&global),
            Some(&global),
            Some(&account),
            Some(&account),
            false,
            false,
        )
        .unwrap();
        assert_eq!(route.pre, Some(pool(value)));
        assert_eq!(route.post, Some(pool(value)));
    }
}

#[test]
fn pre_and_post_pools_may_hold_several_members() {
    let several = pool_of(&["127.0.0.1:1081", "http://127.0.0.1:1082"]);
    let route =
        resolve_account_route(Some(&several), Some(&several), None, None, false, false).unwrap();
    assert_eq!(route.pre, Some(several.clone()));
    assert_eq!(route.post, Some(several.clone()));
    let account = PoolOverride::Pool(several);
    assert!(
        resolve_account_route(None, None, Some(&account), Some(&account), false, false).is_ok()
    );
    assert!(resolve_account_route(None, None, Some(&account), None, true, false).is_err());
}

fn many(first_port: u16, count: u16) -> ProxyPool {
    ProxyPool::new(
        (first_port..first_port + count)
            .map(|port| format!("127.0.0.1:{port}").parse().unwrap())
            .collect(),
    )
    .unwrap()
}

fn users_with_pre(pools: Vec<Option<PoolOverride>>) -> UsersConfig {
    UsersConfig {
        users: pools.into_iter().map(|pre| user(true, pre, None)).collect(),
    }
}

#[test]
fn pre_capacity_counts_one_client_per_extra_endpoint() {
    let none = users_with_pre(Vec::new());
    assert!(validate_pre_capacity(&none, Some(&many(2000, 16))).is_ok());
    assert!(validate_pre_capacity(&none, Some(&many(2000, 17))).is_err());

    let own = |count| Some(PoolOverride::Pool(many(3000, count)));
    assert!(validate_pre_capacity(&users_with_pre(vec![own(15)]), None).is_ok());
    assert!(validate_pre_capacity(&users_with_pre(vec![own(16)]), None).is_err());

    let global = many(2000, 2);
    assert!(validate_pre_capacity(&users_with_pre(vec![own(14)]), Some(&global)).is_ok());
    assert!(validate_pre_capacity(&users_with_pre(vec![own(15)]), Some(&global)).is_err());

    let direct = Some(PoolOverride::Disabled);
    assert!(validate_pre_capacity(
        &users_with_pre(vec![direct.clone(), own(13)]),
        Some(&global)
    )
    .is_ok());
    assert!(validate_pre_capacity(&users_with_pre(vec![direct, own(14)]), Some(&global)).is_err());
}

#[test]
fn pre_capacity_shares_endpoints_and_skips_disabled_accounts() {
    let global = many(2000, 4);
    let shared = Some(PoolOverride::Pool(many(2002, 4)));
    let users = users_with_pre(vec![shared.clone(), shared]);
    assert!(validate_pre_capacity(&users, Some(&global)).is_ok());
    let mut off = users_with_pre(vec![Some(PoolOverride::Pool(many(5000, 20)))]);
    off.users[0].is_enabled = false;
    assert!(validate_pre_capacity(&off, None).is_ok());
}

#[test]
fn distinct_singleton_post_pools_reject_at_the_65th_scope() {
    // Каждый отдельный состав post-пула занимает область ротации;
    // граница детерминирована — 64 области допускаются, 65-я отказ.
    let users = |count: usize| UsersConfig {
        users: (0..count)
            .map(|index| {
                user(
                    true,
                    None,
                    Some(PoolOverride::Pool(pool(&format!(
                        "127.0.0.1:{}",
                        7000 + index
                    )))),
                )
            })
            .collect(),
    };
    assert!(validate_account_routes(&users(64), None, None, false, false).is_ok());
    let error = validate_account_routes(&users(65), None, None, false, false).unwrap_err();
    assert!(error.to_string().contains("more than 64"), "{error}");
    // Выключенный аккаунт не занимает область.
    let mut off = users(65);
    off.users[64].is_enabled = false;
    assert!(validate_account_routes(&off, None, None, false, false).is_ok());
}

/// Candidate registry that fits a FRESH map can still fail against a
/// LIVE map whose scopes are already retained by the running server.
#[test]
fn retained_map_rejects_policy_that_fits_fresh() {
    let users = |count: usize| UsersConfig {
        users: (0..count)
            .map(|index| {
                user(
                    true,
                    None,
                    Some(PoolOverride::Pool(pool(&format!(
                        "127.0.0.1:{}",
                        8000 + index
                    )))),
                )
            })
            .collect(),
    };
    let retained = route_pool::ScopeMap::new();
    let held: Vec<_> = (0..64)
        .map(|index| {
            retained
                .scope_for(&pool(&format!("127.0.0.1:{}", 9000 + index)))
                .unwrap()
        })
        .collect();
    // Fresh maps: 64 candidate scopes fit exactly.
    assert!(crate::route::validate_retained_route_pools(
        &users(64),
        None,
        None,
        &route_pool::ScopeMap::new(),
        &route_pool::ScopeMap::new()
    )
    .is_ok());
    // Live maps with 64 scopes in use: zero candidates still fit...
    assert!(crate::route::validate_retained_route_pools(
        &users(0),
        None,
        None,
        &retained,
        &retained
    )
    .is_ok());
    // ...but even ONE new distinct pool exceeds the capacity.
    let error =
        crate::route::validate_retained_route_pools(&users(1), None, None, &retained, &retained)
            .unwrap_err();
    assert!(error.to_string().contains("more than 64"), "{error}");
    // Scopes nothing uses any more are freed by the check itself.
    drop(held);
    assert!(crate::route::validate_retained_route_pools(
        &users(1),
        None,
        None,
        &retained,
        &retained
    )
    .is_ok());
}

#[tokio::test]
async fn admitted_route_uses_lease_snapshot_across_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.ktav");
    let global = global_pool();
    let pre = pool("127.0.0.1:1082|alice:secret");
    let post = pool("127.0.0.1:1081|bob:secret");
    let mut account = user(
        true,
        Some(PoolOverride::Pool(pre.clone())),
        Some(PoolOverride::Pool(post.clone())),
    );
    account.hash = auth::compute_hash("pw").unwrap();
    let mut users = UsersConfig {
        users: vec![account],
    };
    users.save(&path).unwrap();
    let state =
        std::sync::Arc::new(auth::AuthState::build_persistent(&users, path.clone()).unwrap());
    let proof = state.verify_proof("test", "pw").unwrap();
    let lease = state.admit(&proof).await.unwrap();
    let snapshot = resolve_admitted_route(Some(&global), None, Some(&lease), false, false).unwrap();
    assert_eq!(
        snapshot,
        AdmittedRoute {
            pre: Some(pre),
            post: Some(post)
        }
    );
    assert!(resolve_admitted_route(Some(&global), None, Some(&lease), false, true).is_err());
    users.users[0].pre_proxies = Some(PoolOverride::Disabled);
    users.users[0].post_proxies = Some(PoolOverride::Disabled);
    users.save(&path).unwrap();
    let reload_state = state.clone();
    let reload = tokio::task::spawn_blocking(move || reload_state.reload());
    assert_eq!(
        resolve_admitted_route(Some(&global), None, Some(&lease), false, false).unwrap(),
        snapshot
    );
    drop(lease);
    reload.await.unwrap().unwrap();
    assert!(state.admit(&proof).await.is_none());
    let fresh = state.verify_proof("test", "pw").unwrap();
    let lease = state.admit(&fresh).await.unwrap();
    assert_eq!(lease.pre_proxies(), Some(&PoolOverride::Disabled));
    assert_eq!(
        resolve_admitted_route(Some(&global), Some(&global), Some(&lease), false, false).unwrap(),
        AdmittedRoute {
            pre: None,
            post: None
        }
    );
    assert!(resolve_admitted_route(Some(&global), None, Some(&lease), false, true).is_err());
}

#[test]
fn post_rejects_bypassing_egress_and_dns() {
    assert!(validate_post_compatibility(true, true, false).is_err());
    assert!(validate_post_compatibility(true, false, true).is_err());
    assert!(validate_post_compatibility(true, false, false).is_ok());
    assert!(validate_post_compatibility(false, true, true).is_ok());
}

#[tokio::test]
async fn post_failure_never_polls_direct_route() {
    let direct_polled = std::cell::Cell::new(false);
    let direct = async {
        direct_polled.set(true);
        Ok::<_, &str>(())
    };
    let post = async { Err::<(), _>("post failed") };
    assert_eq!(
        select_post_route(true, direct, post).await,
        Err("post failed")
    );
    assert!(!direct_polled.get());
}

#[tokio::test]
async fn no_post_never_polls_post_route() {
    let post_polled = std::cell::Cell::new(false);
    let direct = async { Ok::<_, &str>(()) };
    let post = async {
        post_polled.set(true);
        Err::<(), _>("unexpected post")
    };
    assert_eq!(select_post_route(false, direct, post).await, Ok(()));
    assert!(!post_polled.get());
}

#[test]
fn account_pre_is_independent_of_global_pre() {
    let users = UsersConfig {
        users: vec![user(true, Some(endpoint()), None)],
    };
    assert!(validate_account_routes(&users, None, None, false, false).is_ok());
    assert!(validate_account_routes(&users, Some(&global_pool()), None, false, false).is_ok());
    let replacement = pool("127.0.0.1:1081");
    assert!(validate_account_routes(&users, Some(&replacement), None, false, false).is_ok());
    let users = UsersConfig {
        users: vec![user(true, None, Some(endpoint()))],
    };
    assert!(validate_account_routes(&users, None, None, false, false).is_ok());
}

/// A post route without the shared post pools must fail closed, never dial
/// direct: `require_post_pools` rejects absent pools and accepts present ones.
#[test]
fn post_route_fails_closed_without_shared_pools() {
    assert!(super::require_post_pools(None).is_err());
    let pools = arti_wrapper::PostPools::new();
    assert!(super::require_post_pools(Some(&pools)).is_ok());
}

fn owner_template_config() -> crate::config::Config {
    let mut cfg = crate::config::Config::default();
    cfg.bridges.use_seeds = false;
    cfg.bridges.auto_fetch = false;
    cfg.warm_pool.enabled = false;
    cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
    cfg
}

fn needs_owner_template(cfg: &crate::config::Config, users: Vec<User>) -> bool {
    tor_socks5_runtime::tor_setup::validate_owner_routes(
        cfg,
        &UsersConfig { users },
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .unwrap()
    .is_some()
}

/// The owner template is built only for an ENABLED account whose effective
/// pre pool differs from the global one and is not direct.
///
/// ROLLBACK THAT FAILS THIS: dropping the `is_enabled` filter fails the
/// disabled-account case; dropping the `effective != global` comparison
/// fails the inherited and identical-pool cases; dropping the
/// `effective.is_some()` guard fails the direct-route case; replacing `any`
/// with a check of the first account fails the last case.
#[test]
fn owner_template_is_needed_only_for_an_enabled_account_with_a_differing_pool() {
    let mut cfg = owner_template_config();
    cfg.pre_proxies = Some(global_pool());
    let other = PoolOverride::Pool(pool("127.0.0.1:1081"));

    assert!(!needs_owner_template(&cfg, vec![]));
    assert!(!needs_owner_template(&cfg, vec![user(true, None, None)]));
    assert!(!needs_owner_template(
        &cfg,
        vec![user(true, Some(endpoint()), None)]
    ));
    assert!(!needs_owner_template(
        &cfg,
        vec![user(false, Some(other.clone()), None)]
    ));
    assert!(!needs_owner_template(
        &cfg,
        vec![user(true, Some(PoolOverride::Disabled), None)]
    ));
    assert!(needs_owner_template(
        &cfg,
        vec![user(true, Some(other.clone()), None)]
    ));
    assert!(needs_owner_template(
        &cfg,
        vec![
            user(true, None, None),
            user(false, Some(other.clone()), None),
            user(true, Some(other.clone()), None),
        ]
    ));

    // Without a global pool any enabled account pool is a difference.
    cfg.pre_proxies = None;
    assert!(needs_owner_template(
        &cfg,
        vec![user(true, Some(other), None)]
    ));
    assert!(!needs_owner_template(&cfg, vec![user(true, None, None)]));
}

/// A differing account pool with a config the template cannot serve is an
/// error, not a silent fallback to the global route.
///
/// ROLLBACK THAT FAILS THIS: swallowing the template error (`.ok()`) turns
/// the error into `Ok(None)`.
#[test]
fn owner_template_errors_are_not_swallowed() {
    let mut cfg = owner_template_config();
    cfg.pre_proxies = Some(global_pool());
    cfg.dns_server.enabled = true;
    let users = UsersConfig {
        users: vec![user(
            true,
            Some(PoolOverride::Pool(pool("127.0.0.1:1081"))),
            None,
        )],
    };
    assert!(tor_socks5_runtime::tor_setup::validate_owner_routes(
        &cfg,
        &users,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
}

#[test]
fn restricted_owner_template_and_alternate_validation() {
    let mut cfg = crate::config::Config::default();
    cfg.bridges.use_seeds = false;
    cfg.bridges.auto_fetch = false;
    cfg.warm_pool.enabled = false;
    cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
    let users = UsersConfig {
        users: vec![user(true, Some(endpoint()), None)],
    };
    let settings = tor_socks5_runtime::tor_setup::validate_owner_routes(
        &cfg,
        &users,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .unwrap()
    .unwrap();
    assert_eq!(settings.bridges.len(), 1);
    assert!(settings.pre_endpoint.is_none());
    assert!(settings.pt_binary.is_none());
    assert!(settings.extra_pt_protocols.is_empty());
    cfg.bridges.use_seeds = true;
    assert!(tor_socks5_runtime::tor_setup::validate_owner_routes(
        &cfg,
        &users,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.bridges.use_seeds = false;
    cfg.bridges.auto_fetch = true;
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.bridges.auto_fetch = false;
    cfg.warm_pool.enabled = true;
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.warm_pool.enabled = false;
    cfg.dns_server.enabled = true;
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.dns_server.enabled = false;
    cfg.upstream.enabled = true;
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_ok());
    assert!(validate_account_routes(&users, None, None, false, true).is_err());
    assert!(validate_account_routes(&users, None, None, false, false).is_ok());
    cfg.upstream.enabled = false;
    cfg.bridges.lines.push(
        "unknownpt 1.2.3.4:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0".into(),
    );
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.bridges.lines.clear();
    assert!(tor_socks5_runtime::tor_setup::restricted_owner_settings(
        &cfg,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .is_err());
    cfg.pre_proxies = Some(global_pool());
    let direct = UsersConfig {
        users: vec![user(true, Some(PoolOverride::Disabled), None)],
    };
    assert!(tor_socks5_runtime::tor_setup::validate_owner_routes(
        &cfg,
        &direct,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .unwrap()
    .is_none());
}

#[test]
fn account_pre_stock_pt_template_uses_current_executable() {
    let mut cfg = crate::config::Config::default();
    cfg.bridges.use_seeds = false;
    cfg.bridges.auto_fetch = false;
    cfg.warm_pool.enabled = false;
    cfg.bridges.lines = vec![
        "1.1.1.1:443 1111111111111111111111111111111111111111".into(),
        "obfs4 8.8.4.4:443 2222222222222222222222222222222222222222 cert=AAA iat-mode=0".into(),
        "webtunnel 8.8.8.8:443 3333333333333333333333333333333333333333 url=https://example.com/x ver=0.0.3".into(),
    ];
    let users = UsersConfig {
        users: vec![user(true, Some(endpoint()), None)],
    };
    let settings = tor_socks5_runtime::tor_setup::validate_owner_routes(
        &cfg,
        &users,
        std::path::Path::new("tor-socks5.ktav"),
        &tor_socks5_runtime::pt::PtBinary::Environment,
    )
    .unwrap()
    .unwrap();
    assert!(settings.pre_endpoint.is_none());
    assert!(settings.stock_pt_proxy);
    assert_eq!(settings.pt_binary, Some(std::env::current_exe().unwrap()));
    assert_eq!(settings.bridges, cfg.bridges.parsed().unwrap().bridges);
    settings.validate_stock_pt_proxy().unwrap();
}
