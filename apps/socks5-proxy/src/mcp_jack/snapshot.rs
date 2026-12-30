//! Explicit allowlists only. Never serialize a config section, error, or Arti description.
use serde_json::{json, Value};
use tor_socks5_server::{PoolControl, PoolHop, ServerMetrics, ServerStatus};

use crate::config::Config;

fn bridges(cfg: &Config) -> Value {
    json!({
        "snapshot": "startup_config",
        "configured_lines": cfg.bridges.lines.len(),
        "sources": cfg.bridges.sources.len(),
        "use_seeds": cfg.bridges.use_seeds,
        "auto_fetch": cfg.bridges.auto_fetch,
        "min_alive": cfg.bridges.min_alive,
    })
}

/// Addresses and health only: a member's login never leaves the process.
pub(super) fn pools(pools: &PoolControl) -> Value {
    let hop = |hop| -> Vec<Value> {
        pools
            .health(hop)
            .into_iter()
            .map(|members| {
                members
                    .into_iter()
                    .map(|member| {
                        json!({
                            "protocol": format!("{:?}", member.protocol).to_lowercase(),
                            "address": member.address,
                            "state": format!("{:?}", member.state).to_lowercase(),
                            "remaining_secs": member.remaining.as_secs(),
                            "quarantines": member.trips,
                            "failures": member.failures,
                        })
                    })
                    .collect()
            })
            .collect()
    };
    json!({ "pre": hop(PoolHop::Pre), "post": hop(PoolHop::Post) })
}

pub(super) fn status(
    cfg: &Config,
    status: &ServerStatus,
    metrics: Option<&ServerMetrics>,
) -> Value {
    // Stopping/stopped retain last-known addresses. Do not substitute configured
    // names or port zero, or deduplicate DNS sockets sharing an address.
    let (state, listeners, live) = match status {
        ServerStatus::Starting => ("starting", &[][..], metrics),
        ServerStatus::Running { listen_addrs } => ("running", listen_addrs.as_slice(), metrics),
        ServerStatus::Stopping { listen_addrs } => ("stopping", listen_addrs.as_slice(), None),
        ServerStatus::Stopped { listen_addrs } => ("stopped", listen_addrs.as_slice(), None),
        _ => ("unknown", &[][..], None),
    };
    let running = live.filter(|_| matches!(status, ServerStatus::Running { .. }));
    let connections = running.map(|metrics| {
        let counts = metrics.connections();
        json!({
            "pending": counts.pending,
            "window": {
                "started": counts.started,
                "connect_ok": counts.connect_ok,
                "connect_failed": counts.connect_failed,
                "relay_closed": counts.relay_closed,
                "relay_errors": counts.relay_errors,
                "client_errors": counts.client_errors,
                "tor_errors": counts.tor_errors,
                "other_errors": counts.other_errors,
            }
        })
    });
    let bootstrap = match live {
        Some(metrics) if !metrics.uses_tor() => json!({"state":"disabled"}),
        Some(metrics) => match metrics.bootstrap() {
            Some((ready, fraction)) => json!({
                "state": if ready { "ready" } else { "not_ready" },
                "fraction": fraction,
            }),
            None => json!({"state":"unavailable"}),
        },
        None => json!({"state":"unavailable"}),
    };
    let dns = match live {
        Some(reader) if reader.dns_exited() => json!({"state":"exited", "listeners":[]}),
        Some(reader) => match reader.dns_listeners() {
            None => json!({"state":"disabled", "listeners":[]}),
            Some(addresses) => json!({
                "state": if addresses.is_empty() { "pending" } else { "listening" },
                "listeners": addresses,
            }),
        },
        None => json!({"state":"unavailable"}),
    };
    json!({
        "dns": dns,
        "state": state,
        "listeners": listeners,
        "tor_bootstrap": bootstrap,
        "connections": connections,
        "bridges": bridges(cfg),
    })
}

pub(super) fn config(cfg: &Config) -> Value {
    json!({
        "snapshot": "startup_config",
        "listener_count": cfg.listen.len(),
        "mcp-jack": {
            "enabled": cfg.mcp_jack.enabled,
            "listen": cfg.mcp_jack.listen,
            "encryption": cfg.mcp_jack.encryption,
        },
        "auth_enabled": cfg.auth.enabled,
        "block_onion": cfg.security.block_onion,
        "upstream_enabled": cfg.upstream.enabled,
        "tor": {"circuit_hops": cfg.tor.circuit_hops, "guard_spread": cfg.tor.guard_spread, "exit_country": cfg.tor.exit_country},
        "bridges": bridges(cfg),
        "watchdog_enabled": cfg.watchdog.enabled,
        "warm_pool_enabled": cfg.warm_pool.enabled,
        "conn_health": {"enabled": cfg.conn_health.enabled, "interval_secs": cfg.conn_health.interval_secs},
        "dns": {"doh_enabled": cfg.dns.doh_enabled, "system_fallback": cfg.dns.system_fallback},
        "dns_server_enabled": cfg.dns_server.enabled,
        "onion_service_count": cfg.onion_services.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BridgeSource, IdentityKey, OnionServiceEntry, ProxyPool};

    #[test]
    fn lifecycle_uses_only_actual_addresses() {
        let cfg = Config::default();
        let starting = status(&cfg, &ServerStatus::Starting, None);
        assert_eq!(starting["listeners"], json!([]));
        assert!(starting["connections"].is_null());
        assert_eq!(starting["tor_bootstrap"]["state"], "unavailable");
        let addr = "[::1]:51923".parse().unwrap();
        let listen_addrs = vec![addr, addr];
        for (state, sample) in [
            (
                "running",
                ServerStatus::Running {
                    listen_addrs: listen_addrs.clone(),
                },
            ),
            (
                "stopping",
                ServerStatus::Stopping {
                    listen_addrs: listen_addrs.clone(),
                },
            ),
            ("stopped", ServerStatus::Stopped { listen_addrs }),
        ] {
            let value = status(&cfg, &sample, None);
            assert_eq!(value["state"], state);
            assert_eq!(value["listeners"], json!(["[::1]:51923", "[::1]:51923"]));
        }
    }

    fn fixture(secret: &str) -> Config {
        let mut cfg = Config {
            listen: vec![format!("{secret}.invalid:1080")],
            ..Config::default()
        };
        cfg.mcp_jack.enabled = true;
        cfg.mcp_jack.listen = "[::1]:8123".parse().unwrap();
        cfg.mcp_jack.encryption = true;
        cfg.mcp_jack.directory = secret.into();
        cfg.mcp_jack.audience = secret.into();
        cfg.auth.users_file = format!("$argon2id${secret}");
        cfg.upstream.address = format!("{secret}.invalid:1080");
        cfg.upstream.username = secret.into();
        cfg.upstream.password = secret.into();
        let endpoint = format!("192.0.2.1:1080|user:{secret}").parse().unwrap();
        cfg.pre_proxies = Some(ProxyPool::new(vec![endpoint]).unwrap());
        cfg.post_proxies = cfg.pre_proxies.clone();
        cfg.bridges.lines = vec![format!("obfs4 192.0.2.2:443 cert={secret}")];
        cfg.bridges.transport = secret.into();
        cfg.bridges.sources = vec![BridgeSource {
            label: secret.into(),
            url: format!("https://example.invalid/{secret}"),
            headers: vec![format!("Authorization: {secret}")],
            cookies: vec![format!("id={secret}")],
            allow_credentials_cross_origin: false,
        }];
        cfg.onion_services.push(OnionServiceEntry {
            nickname: secret.into(),
            enabled: true,
            address: Some(format!("{secret}.onion")),
            key: Some(IdentityKey::new(secret).unwrap()),
            circuit_hops: 4,
            bridge_group: None,
            bridges: None,
            ports: vec![],
        });
        cfg
    }

    #[test]
    fn changing_secrets_cannot_change_either_snapshot() {
        let a = fixture("AlphaSecret1");
        let b = fixture("DifferentSecret2");
        let value = config(&a);
        assert_eq!(value, config(&b));
        assert_eq!(
            value["mcp-jack"],
            json!({"enabled":true,"listen":"[::1]:8123","encryption":true})
        );
        let public = status(&a, &ServerStatus::Starting, None);
        assert_eq!(public, status(&b, &ServerStatus::Starting, None));
        assert_eq!(value["snapshot"], "startup_config");
        assert_eq!(public["bridges"]["snapshot"], "startup_config");
        assert_eq!(public["bridges"]["configured_lines"], 1);
        assert_eq!(public["bridges"]["sources"], 1);
        for snapshot in [public, value] {
            let text = snapshot.to_string();
            for forbidden in [
                "AlphaSecret1",
                "192.0.2.",
                "$argon2id",
                "cert=",
                "Authorization:",
            ] {
                assert!(!text.contains(forbidden));
            }
        }
    }
}
