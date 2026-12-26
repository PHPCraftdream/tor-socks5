//! Route resolution for the pre and post proxy pools, and the Tor connect
//! step that applies a post pool.

use std::sync::Arc;

use arti_wrapper::{AccountIsolation, PostPools, RoutedStream, Socks5PreEndpoint, TorTunnel};
use auth::UsersConfig;
use proxy_config::{Config, PoolOverride, ProxyPool, Socks5Endpoint};

/// Tor clients that can run next to the main one, one per extra pre endpoint.
/// Shared limit: `server::owners::MAX_OWNERS` and the owners' storage slots
/// derive from this constant.
pub(crate) const MAX_PRE_OWNERS: usize = 15;

/// Client-side description of a pre pool member for the Tor client.
pub(crate) fn pre_endpoint(endpoint: &Socks5Endpoint) -> Socks5PreEndpoint {
    Socks5PreEndpoint::from_pool_member(endpoint)
}

/// Rejects pre routes that would need more Tor clients than the process hosts.
///
/// The main client uses one member of the global pool; every other distinct
/// pre endpoint needs a client of its own, and so does a direct route next to
/// a global pool.
pub(crate) fn validate_pre_capacity(
    users: &UsersConfig,
    global: Option<&ProxyPool>,
) -> anyhow::Result<()> {
    let mut distinct: Vec<Socks5Endpoint> = Vec::new();
    let mut direct_next_to_pool = false;
    let mut add = |pool: &ProxyPool| {
        for member in pool.members() {
            if !distinct.contains(member) {
                distinct.push(member.clone());
            }
        }
    };
    if let Some(pool) = global {
        add(pool);
    }
    for user in users.users.iter().filter(|user| user.is_enabled) {
        match proxy_config::resolve_pool(global, user.pre_proxies.as_ref()) {
            Some(pool) => add(&pool),
            None => direct_next_to_pool |= global.is_some(),
        }
    }
    let clients = distinct.len().saturating_sub(usize::from(global.is_some()))
        + usize::from(direct_next_to_pool);
    if clients > MAX_PRE_OWNERS {
        anyhow::bail!(
            "pre_proxies need {clients} extra Tor clients but the limit is {MAX_PRE_OWNERS} \
             (one per distinct pre endpoint besides the main client's)"
        );
    }
    Ok(())
}

/// Полная проверка маршрутов и совместимости слушателей/эгресса.
///
/// Единая точка для CLI-офлайн-хука и фазы валидации: pre- и post-
/// совместимость с DNS/onion/upstream, отказ DNS вместе с upstream и
/// проверка маршрутов всех включённых аккаунтов. `upstream` — факт
/// выбранного upstream-эгресса (после `pick_upstream`, если он есть).
pub(crate) fn validate_route_configuration(
    config: &Config,
    users: &UsersConfig,
    upstream: bool,
) -> anyhow::Result<()> {
    let dns = config.dns_server.enabled;
    let onion = config.onion_services.iter().any(|service| service.enabled);
    crate::startup::validate_pre_compatibility(config.pre_proxies.is_some(), dns, onion, upstream)?;
    validate_post_compatibility(config.post_proxies.is_some(), dns, upstream)?;
    if dns && upstream {
        anyhow::bail!(
            "dns_server.enabled requires Tor egress, not an upstream SOCKS5 proxy — \
             disable dns_server or remove the upstream"
        );
    }
    validate_account_routes(
        users,
        config.pre_proxies.as_ref(),
        config.post_proxies.as_ref(),
        dns,
        upstream,
    )
}

/// Проверить все включённые маршруты до запуска сети.
pub(crate) fn validate_account_routes(
    users: &UsersConfig,
    global_pre: Option<&ProxyPool>,
    global_post: Option<&ProxyPool>,
    dns: bool,
    upstream: bool,
) -> anyhow::Result<()> {
    for user in users.users.iter().filter(|user| user.is_enabled) {
        resolve_account_route(
            global_pre,
            global_post,
            user.pre_proxies.as_ref(),
            user.post_proxies.as_ref(),
            dns,
            upstream,
        )?;
    }
    validate_distinct_pools(
        users,
        global_pre,
        global_post,
        &route_pool::ScopeMap::new(),
        &route_pool::ScopeMap::new(),
    )?;
    validate_pre_capacity(users, global_pre)
}

/// Та же проверка предела областей против ЖИВЫХ карт рантайма.
///
/// Держит карту на «уже занятые» области и допускает кандидатов только
/// если суммарное число не превысит `MAX_SCOPES`.
pub(crate) fn validate_retained_route_pools(
    users: &UsersConfig,
    global_pre: Option<&ProxyPool>,
    global_post: Option<&ProxyPool>,
    pre_scopes: &route_pool::ScopeMap,
    post_scopes: &route_pool::ScopeMap,
) -> anyhow::Result<()> {
    validate_distinct_pools(users, global_pre, global_post, pre_scopes, post_scopes)
}

/// Проверить предел различных пулов до обработки запросов.
///
/// Ротация держит состояние области на каждый отдельный состав пула
/// (`route_pool::ScopeMap`, максимум 64 области); при превышении запрос
/// упал бы уже в рантайме. Здесь тот же метод допуска (`validate_capacity`)
/// применяется заранее к глобальным и эффективным пулам включённых
/// аккаунтов, pre и post считаются независимо в отдельных картах.
/// Порядок членов не важен: области с одинаковыми членами делятся.
fn validate_distinct_pools(
    users: &UsersConfig,
    global_pre: Option<&ProxyPool>,
    global_post: Option<&ProxyPool>,
    pre_scopes: &route_pool::ScopeMap,
    post_scopes: &route_pool::ScopeMap,
) -> anyhow::Result<()> {
    let mut pre_candidates: Vec<ProxyPool> = Vec::new();
    let mut post_candidates: Vec<ProxyPool> = Vec::new();
    if let Some(pool) = global_pre {
        pre_candidates.push(pool.clone());
    }
    if let Some(pool) = global_post {
        post_candidates.push(pool.clone());
    }
    for user in users.users.iter().filter(|user| user.is_enabled) {
        if let Some(pool) = proxy_config::resolve_pool(global_pre, user.pre_proxies.as_ref()) {
            pre_candidates.push(pool);
        }
        if let Some(pool) = proxy_config::resolve_pool(global_post, user.post_proxies.as_ref()) {
            post_candidates.push(pool);
        }
    }
    pre_scopes
        .validate_capacity(&pre_candidates)
        .map_err(|error| anyhow::anyhow!("pre_proxies: {error}"))?;
    post_scopes
        .validate_capacity(&post_candidates)
        .map_err(|error| anyhow::anyhow!("post_proxies: {error}"))?;
    Ok(())
}

/// Собственный снимок разрешённых маршрутов.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AdmittedRoute {
    pub(crate) pre: Option<ProxyPool>,
    pub(crate) post: Option<ProxyPool>,
}

/// Разрешить pre и post независимо.
pub(crate) fn resolve_account_route(
    global_pre: Option<&ProxyPool>,
    global_post: Option<&ProxyPool>,
    account_pre: Option<&PoolOverride>,
    account_post: Option<&PoolOverride>,
    dns: bool,
    upstream: bool,
) -> anyhow::Result<AdmittedRoute> {
    let pre = proxy_config::resolve_pool(global_pre, account_pre);
    let post = proxy_config::resolve_pool(global_post, account_post);
    if upstream && global_pre.is_some() {
        anyhow::bail!("global pre_proxies cannot be combined with upstream egress");
    }
    if pre.is_some() && (dns || upstream) {
        anyhow::bail!("pre_proxies cannot be combined with DNS listener or upstream egress");
    }
    validate_post_compatibility(post.is_some(), dns, upstream)?;
    Ok(AdmittedRoute { pre, post })
}

/// Маршрут определяется только из допущенного снимка.
pub(crate) fn resolve_admitted_route(
    global_pre: Option<&ProxyPool>,
    global_post: Option<&ProxyPool>,
    lease: Option<&auth::AdmissionLease>,
    dns: bool,
    upstream: bool,
) -> anyhow::Result<AdmittedRoute> {
    resolve_account_route(
        global_pre,
        global_post,
        lease.and_then(|lease| lease.pre_proxies()),
        lease.and_then(|lease| lease.post_proxies()),
        dns,
        upstream,
    )
}

/// Не допустить обход post через независимый DNS или upstream вместо Tor.
pub(crate) fn validate_post_compatibility(
    post: bool,
    dns: bool,
    upstream: bool,
) -> anyhow::Result<()> {
    if post && (dns || upstream) {
        anyhow::bail!("post_proxies cannot be combined with DNS listener or upstream egress");
    }
    Ok(())
}

/// Выбрать один маршрут; ошибка post не запускает прямой путь.
pub(crate) async fn select_post_route<T, D, P>(use_post: bool, direct: D, post: P) -> T
where
    D: std::future::Future<Output = T>,
    P: std::future::Future<Output = T>,
{
    if use_post {
        post.await
    } else {
        direct.await
    }
}

/// Общие post-пулы обязательны для post-маршрута; их отсутствие — ошибка.
fn require_post_pools(pools: Option<&PostPools>) -> arti_wrapper::Result<&PostPools> {
    pools
        .ok_or_else(|| arti_wrapper::TorError::PostSocks(socks5_proto::client::Error::InvalidInput))
}

/// Установить соединение через Tor и необязательный post-пул.
///
/// Члены пула перебираются по очереди в пределах общего срока; исчерпанный
/// пул — ошибка, прямой путь не используется.
///
/// cancel-safe: NO — при отмене частично открытый поток отбрасывается.
pub(crate) async fn connect_tor_route(
    tor: &arti_wrapper::TorTunnel,
    post: Option<&ProxyPool>,
    pools: Option<&PostPools>,
    iso: Option<&AccountIsolation>,
    host: &str,
    port: u16,
) -> Result<arti_wrapper::RoutedStream, arti_wrapper::TorError> {
    let post_connect = async {
        let pool = match post {
            Some(pool) => pool,
            None => {
                return Err(arti_wrapper::TorError::PostSocks(
                    socks5_proto::client::Error::InvalidInput,
                ));
            }
        };
        let pools = require_post_pools(pools)?;
        pools
            .connect_isolated(
                tor,
                pool,
                host,
                port,
                std::time::Instant::now() + crate::upstream::UPSTREAM_SETUP_DEADLINE,
                iso,
            )
            .await
    };
    let direct_connect = async {
        tor.connect_isolated(host, port, iso)
            .await
            .map(arti_wrapper::RoutedStream::from)
    };
    select_post_route(post.is_some(), direct_connect, post_connect).await
}

// RPITIT + Send: внутренний интерфейс без динамической диспетчеризации.
pub(crate) trait TorConnector {
    fn connect<'a>(
        &'a mut self,
        tor: &'a TorTunnel,
        post: Option<&'a ProxyPool>,
        host: &'a str,
        port: u16,
    ) -> impl std::future::Future<Output = arti_wrapper::Result<RoutedStream>> + Send + 'a;
    /// Set the account isolation applied to the next connects; `None` keeps
    /// anonymous shared-circuit behavior. Default: no-op (no isolation).
    fn set_account_isolation(&mut self, _iso: Option<arti_wrapper::AccountIsolation>) {}
}

/// The connector of the running server: Tor plus the shared post pools.
/// Pools are `None` on egress paths that never dial Tor (upstream).
pub(crate) struct RealTorConnector {
    pools: Option<Arc<PostPools>>,
    iso: Option<AccountIsolation>,
}

impl RealTorConnector {
    pub(crate) fn new(pools: Option<Arc<PostPools>>) -> Self {
        Self { pools, iso: None }
    }
}

impl TorConnector for RealTorConnector {
    fn connect<'a>(
        &'a mut self,
        tor: &'a TorTunnel,
        post: Option<&'a ProxyPool>,
        host: &'a str,
        port: u16,
    ) -> impl std::future::Future<Output = arti_wrapper::Result<RoutedStream>> + Send + 'a {
        connect_tor_route(
            tor,
            post,
            self.pools.as_deref(),
            self.iso.as_ref(),
            host,
            port,
        )
    }

    fn set_account_isolation(&mut self, iso: Option<arti_wrapper::AccountIsolation>) {
        self.iso = iso;
    }
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod endpoint_guard_tests;
