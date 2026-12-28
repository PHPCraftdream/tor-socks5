use super::diagnostics::{load_bridge_store_logged_with, native_start_listen_addr_with_throw};
use super::{global_pre_endpoint, reject_unserved_account_pre_routes};
use auth::{User, UsersConfig};
use bridge_line::BridgeLine;
use proxy_config::{BridgesConfig, Config, PoolOverride, ProxyPool, Socks5Endpoint};

#[test]
fn native_start_empty_listen_throws_runtime_exception_through_production_path() {
    let mut thrown = Vec::new();
    let result = native_start_listen_addr_with_throw(&[], |class, message| {
        thrown.push((class.to_owned(), message.to_owned()))
    });
    assert!(result.is_err());
    assert_eq!(thrown.len(), 1);
    assert_eq!(thrown[0].0, "java/lang/RuntimeException");
    assert!(thrown[0].1.contains("no addresses configured"));
}

#[test]
fn native_start_valid_listen_does_not_throw() {
    let mut thrown = Vec::new();
    let result =
        native_start_listen_addr_with_throw(&["127.0.0.1:9050".to_owned()], |class, message| {
            thrown.push((class.to_owned(), message.to_owned()))
        });
    assert_eq!(result.unwrap(), "127.0.0.1:9050".parse().unwrap());
    assert!(thrown.is_empty());
}

#[test]
fn bridge_store_load_failure_logs_without_error_details() {
    let mut warnings = Vec::new();
    let dir = tempfile::tempdir().unwrap();
    let result = load_bridge_store_logged_with(dir.path().to_path_buf(), |message| {
        warnings.push(message.to_owned())
    });
    assert!(result.is_err());
    assert_eq!(warnings, ["could not load bridge store"]);
}

#[test]
fn native_start_uses_the_first_listen_address() {
    assert_eq!(
        native_start_listen_addr_with_throw(
            &["127.0.0.1:9050".to_owned(), "127.0.0.1:9051".to_owned()],
            |_, _| panic!("valid listener must not throw"),
        )
        .unwrap(),
        "127.0.0.1:9050".parse().unwrap()
    );
}

#[test]
fn native_start_rejects_an_invalid_listen_address() {
    let error = native_start_listen_addr_with_throw(&["not-an-address".to_owned()], |_, _| {})
        .unwrap_err()
        .to_string();
    assert!(error.contains("parsing listen address"), "{error}");
}

fn endpoint(address: &str) -> Socks5Endpoint {
    address.parse().unwrap()
}

fn pool() -> ProxyPool {
    endpoint("127.0.0.1:9050").into()
}

fn other_pool() -> ProxyPool {
    endpoint("127.0.0.1:9051").into()
}

/// An authenticated loopback upstream: the documented chain-egress shape.
fn authed_pool() -> ProxyPool {
    endpoint("socks5://127.0.0.1:9050|svc:torsvc").into()
}

fn plain_bridge() -> BridgeLine {
    "192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        .parse()
        .unwrap()
}

fn transport_bridge() -> BridgeLine {
    "obfs4 192.0.2.2:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=ZZZ iat-mode=0"
        .parse()
        .unwrap()
}

/// A config that asks for the global pre proxy with everything else in order.
fn pre_config() -> Config {
    Config {
        pre_proxies: Some(pool()),
        bridges: BridgesConfig {
            auto_fetch: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

fn user(enabled: bool, pre: Option<PoolOverride>) -> User {
    User {
        name: "account".to_owned(),
        hash: "unused".to_owned(),
        is_enabled: enabled,
        allowed_onion: false,
        allowed_clients: None,
        pre_proxies: pre,
        post_proxies: None,
    }
}

fn users(user: User) -> UsersConfig {
    UsersConfig { users: vec![user] }
}

#[test]
fn without_a_global_pre_nothing_is_required_of_the_bridges() {
    let config = Config::default();
    assert_eq!(global_pre_endpoint(&config, &[]), Ok(None));
    assert_eq!(
        global_pre_endpoint(&config, &[transport_bridge()]),
        Ok(None)
    );
}

#[test]
fn a_single_endpoint_with_plain_bridges_is_served() {
    let served = global_pre_endpoint(&pre_config(), &[plain_bridge()]);
    assert_eq!(served, Ok(Some(endpoint("127.0.0.1:9050"))));
}

#[test]
fn a_pool_of_several_endpoints_is_refused() {
    let mut config = pre_config();
    config.pre_proxies =
        Some(ProxyPool::new(vec![endpoint("127.0.0.1:9050"), endpoint("127.0.0.1:9051")]).unwrap());
    let error = global_pre_endpoint(&config, &[plain_bridge()]).unwrap_err();
    assert!(error.contains("single endpoint"), "{error}");
}

#[test]
fn an_authenticated_loopback_upstream_is_served() {
    let mut config = pre_config();
    config.pre_proxies = Some(authed_pool());
    let served = global_pre_endpoint(&config, &[plain_bridge()]);
    assert_eq!(
        served,
        Ok(Some(endpoint("socks5://127.0.0.1:9050|svc:torsvc")))
    );
}

#[test]
fn a_non_loopback_upstream_is_refused() {
    let mut config = pre_config();
    config.pre_proxies = Some(endpoint("192.0.2.10:9050").into());
    let error = global_pre_endpoint(&config, &[plain_bridge()]).unwrap_err();
    assert!(error.contains("loopback"), "{error}");
}

#[test]
fn a_global_pre_without_explicit_bridges_is_served() {
    assert_eq!(
        global_pre_endpoint(&pre_config(), &[]),
        Ok(Some(endpoint("127.0.0.1:9050")))
    );
}

#[test]
fn a_pluggable_transport_bridge_behind_a_pre_proxy_is_served() {
    assert_eq!(
        global_pre_endpoint(&pre_config(), &[plain_bridge(), transport_bridge()]),
        Ok(Some(endpoint("127.0.0.1:9050")))
    );
}

#[test]
fn a_webtunnel_bridge_behind_a_pre_proxy_is_served() {
    let mut webtunnel = transport_bridge();
    webtunnel.transport = Some("webtunnel".to_owned());
    assert_eq!(
        global_pre_endpoint(&pre_config(), &[webtunnel]),
        Ok(Some(endpoint("127.0.0.1:9050")))
    );
}

#[test]
fn an_unknown_transport_bridge_behind_a_pre_proxy_is_refused() {
    let mut unknown = transport_bridge();
    unknown.transport = Some("snowflake".to_owned());
    let error = global_pre_endpoint(&pre_config(), &[unknown]).unwrap_err();
    assert!(error.contains("obfs4"), "{error}");
}

#[test]
fn auto_fetch_is_refused_with_a_pre_proxy() {
    let mut config = pre_config();
    config.bridges.auto_fetch = true;
    let error = global_pre_endpoint(&config, &[plain_bridge()]).unwrap_err();
    assert!(error.contains("auto_fetch"), "{error}");
}

#[test]
fn an_account_may_restate_the_global_pre_route_or_leave_it() {
    let global = pool();
    for setting in [None, Some(PoolOverride::Pool(global.clone()))] {
        let accounts = users(user(true, setting));
        assert!(reject_unserved_account_pre_routes(Some(&global), &accounts).is_ok());
    }
}

#[test]
fn an_account_with_another_route_than_the_global_one_is_refused() {
    let global = pool();
    for setting in [
        Some(PoolOverride::Pool(other_pool())),
        Some(PoolOverride::Disabled),
    ] {
        let accounts = users(user(true, setting));
        assert!(
            reject_unserved_account_pre_routes(Some(&global), &accounts).is_err(),
            "a second Tor client would be needed"
        );
    }
}

#[test]
fn without_a_global_pre_only_an_account_pool_is_refused() {
    let own = users(user(true, Some(PoolOverride::Pool(pool()))));
    assert!(reject_unserved_account_pre_routes(None, &own).is_err());
    let none = users(user(true, Some(PoolOverride::Disabled)));
    assert!(reject_unserved_account_pre_routes(None, &none).is_ok());
    let mut post_only = user(true, None);
    post_only.post_proxies = Some(PoolOverride::Pool(pool()));
    assert!(reject_unserved_account_pre_routes(None, &users(post_only)).is_ok());
}

#[test]
fn disabled_accounts_are_not_checked() {
    let off = users(user(false, Some(PoolOverride::Pool(other_pool()))));
    assert!(reject_unserved_account_pre_routes(Some(&pool()), &off).is_ok());
    assert!(reject_unserved_account_pre_routes(None, &off).is_ok());
}
