//! What the Android engine can serve of the configured pre routes.

use auth::UsersConfig;
use bridge_line::BridgeLine;
use proxy_config::{resolve_pool, Config, ProxyPool, Socks5Endpoint};
use resocks5_net::types::ProxyProtocol;

/// The one global pre proxy the Android engine can serve, if the config has it.
///
/// The engine runs a single Tor client, so a pre route is possible only when
/// every connection uses the same endpoint. Refused at start: multiple
/// endpoints, PT bridges other than obfs4/webtunnel, `auto_fetch`, a
/// non-loopback endpoint, and the https wire protocol.
pub(super) fn global_pre_endpoint(
    config: &Config,
    bridges: &[BridgeLine],
) -> Result<Option<Socks5Endpoint>, String> {
    let Some(pool) = config.pre_proxies.as_ref() else {
        return Ok(None);
    };
    let member = pool.sole_member().ok_or_else(|| {
        "Android runs one Tor client, so global pre_proxies must be a single endpoint".to_owned()
    })?;
    if !member.address().ip().is_loopback() {
        // A local chain-egress hop (docs/android/multi-instance.md); a remote
        // endpoint would carry credentials and Tor channel traffic off-device.
        return Err(
            "the Android pre proxy must be a loopback endpoint; a remote upstream is refused"
                .to_owned(),
        );
    }
    if matches!(member.protocol(), ProxyProtocol::Https) {
        return Err(
            "the Android pre proxy protocol must be socks5 or http; https is refused".to_owned(),
        );
    }
    if bridges.iter().any(|bridge| {
        matches!(
            bridge.transport.as_deref(),
            Some(transport) if transport != "obfs4" && transport != "webtunnel"
        )
    }) {
        return Err("Android cannot route pluggable-transport bridges other than obfs4 or webtunnel through a pre proxy; use obfs4, webtunnel or plain bridges, or remove pre_proxies".to_owned());
    }
    if config.bridges.auto_fetch {
        return Err("global pre_proxies requires bridges.auto_fetch to be disabled".to_owned());
    }
    Ok(Some(member.clone()))
}

/// Accounts may only restate the global pre route: another endpoint, or none
/// next to a global one, would need a second Tor client.
pub(super) fn reject_unserved_account_pre_routes(
    global: Option<&ProxyPool>,
    users: &UsersConfig,
) -> Result<(), String> {
    for user in users.users.iter().filter(|user| user.is_enabled) {
        let effective = resolve_pool(global, user.pre_proxies.as_ref());
        if effective.as_ref() != global {
            return Err("an account's pre_proxies differs from the global route; Android runs one Tor client".to_owned());
        }
    }
    Ok(())
}
