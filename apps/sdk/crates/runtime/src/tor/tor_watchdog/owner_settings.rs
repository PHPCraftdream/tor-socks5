use super::*;

/// Создаёт ограниченный шаблон владельца без сетевых операций.
/// Вызывающий код обязан проверить эффективный upstream с учётом CLI и задать pre endpoint.
pub fn restricted_owner_settings(
    cfg: &Config,
    config_path: &Path,
    pt: &crate::pt::PtBinary,
) -> Result<Settings> {
    restricted_owner_settings_with_policy(cfg, config_path, pt)
}

fn restricted_owner_settings_with_policy(
    cfg: &Config,
    config_path: &Path,
    pt: &crate::pt::PtBinary,
) -> Result<Settings> {
    restricted_owner_settings_with_override(
        cfg,
        config_path,
        std::env::var_os("TOR_PT_BINARY").as_deref(),
        pt,
    )
}

fn restricted_owner_settings_with_override(
    cfg: &Config,
    config_path: &Path,
    pt_override: Option<&std::ffi::OsStr>,
    pt: &crate::pt::PtBinary,
) -> Result<Settings> {
    if cfg.dns_server.enabled || cfg.onion_services.iter().any(|service| service.enabled) {
        bail!("pre_proxies is incompatible with DNS listener, onion services, or upstream egress");
    }
    if cfg.bridges.use_seeds || cfg.bridges.auto_fetch {
        bail!("pre_proxies requires bridges.use_seeds and bridges.auto_fetch to be disabled");
    }
    if cfg.warm_pool.enabled {
        bail!("pre_proxies is incompatible with warm_pool.enabled");
    }
    for line in &cfg.bridges.lines {
        if !line.starts_with(bridge_probe::DNS_HINT_PREFIX) {
            let bridge: BridgeLine = line.parse().context("parsing configured bridge")?;
            if bridge
                .transport
                .as_deref()
                .is_some_and(|p| !matches!(p, "obfs4" | "webtunnel"))
            {
                bail!(
                    "pre_proxies does not support pluggable transport bridges with unknown protocols"
                );
            }
        }
    }
    let bridges = cfg
        .bridges
        .parsed()
        .context("parsing bridges from config")?
        .bridges;
    if bridges.is_empty() {
        bail!("pre_proxies requires at least one explicitly configured usable bridge");
    }
    let needs_pt = bridges.iter().any(|b| b.transport.is_some());
    let override_path = match pt {
        crate::pt::PtBinary::Explicit(_) => None,
        crate::pt::PtBinary::Environment => crate::pt::pt_binary_override_from(pt_override),
    };
    let explicit = matches!(pt, crate::pt::PtBinary::Explicit(_));
    let pt_binary = if needs_pt {
        Some(match pt {
            // Shared helper: same info! line and SDK14 test observer as the
            // main `build_tor_settings` resolution.
            crate::pt::PtBinary::Explicit(_) => crate::pt::resolve_pt_binary(pt)?,
            crate::pt::PtBinary::Environment => {
                // Same resolution as `tor_setup` (shared info! lines and
                // test observer) when the injected override is the real
                // process env; a synthetic override keeps the test seam
                // deterministic without touching the process env.
                let env_var = std::env::var_os("TOR_PT_BINARY");
                let env_now = env_var.as_deref();
                if pt_override == env_now {
                    crate::pt::resolve_pt_binary(pt)?
                } else {
                    match &override_path {
                        Some(path) => path.clone(),
                        None => std::env::current_exe().context("resolving current_exe for PT")?,
                    }
                }
            }
        })
    } else {
        None
    };
    let settings = Settings {
        bridges,
        state_dir: Some(arti_base_dir(config_path)),
        pre_endpoint: None,
        pt_binary,
        stock_pt_proxy: needs_pt && !explicit && override_path.is_none(),
        extra_pt_protocols: Vec::new(),
        obfs4_iat_mode: cfg.bridges.iat_mode_override(),
        ..settings_for_config(cfg)
    };
    settings.validate_stock_pt_proxy()?;
    Ok(settings)
}

/// Проверяет отличающиеся действующие pre-маршруты до сетевых операций.
/// Прямому альтернативному маршруту шаблон не нужен; вызывающий код обязан
/// проверить эффективный upstream с учётом CLI и сохранить шаблон для перезагрузки.
pub fn validate_owner_routes(
    cfg: &Config,
    users: &auth::UsersConfig,
    config_path: &Path,
    pt: &crate::pt::PtBinary,
) -> Result<Option<Settings>> {
    let global = cfg.pre_proxies.clone();
    if users
        .users
        .iter()
        .filter(|user| user.is_enabled)
        .any(|user| {
            let effective =
                proxy_config::resolve_pool(cfg.pre_proxies.as_ref(), user.pre_proxies.as_ref());
            effective.is_some() && effective != global
        })
    {
        return restricted_owner_settings(cfg, config_path, pt).map(Some);
    }
    Ok(None)
}

/// How long each pre pool member gets to answer the startup handshake check.
const ANCHOR_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Picks the pre pool member the main Tor client bootstraps through: the first
/// one in configuration order that answers a direct handshake check.
///
/// A pool of one member is taken as it is, so a dead proxy still shows up as a
/// bootstrap failure. Only the member's position is logged, never its address.
pub(super) async fn select_anchor(
    pool: &proxy_config::ProxyPool,
) -> Result<&proxy_config::Socks5Endpoint> {
    select_anchor_with(pool, |member, deadline| {
        let member = member.clone();
        async move {
            let Ok(proxy) = route_pool::proxy_config(&member) else {
                return arti_wrapper::ProxyProbe::Dead;
            };
            arti_wrapper::probe_proxy_direct(&proxy, deadline).await
        }
    })
    .await
}

async fn select_anchor_with<F, Fut>(
    pool: &proxy_config::ProxyPool,
    probe: F,
) -> Result<&proxy_config::Socks5Endpoint>
where
    F: Fn(&proxy_config::Socks5Endpoint, std::time::Instant) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = arti_wrapper::ProxyProbe> + Send,
{
    if let Some(only) = pool.sole_member() {
        return Ok(only);
    }
    let members = pool.members();
    let deadline = tokio::time::Instant::now().into_std() + ANCHOR_PROBE_TIMEOUT;
    let probe = std::sync::Arc::new(probe);
    let (tx, mut rx) = tokio::sync::mpsc::channel(members.len().max(1));
    for (index, member) in members.iter().enumerate() {
        match route_pool::proxy_config(member) {
            Ok(_proxy) => {
                let tx = tx.clone();
                let member = member.clone();
                let probe = std::sync::Arc::clone(&probe);
                tokio::spawn(async move {
                    let alive = probe(&member, deadline).await == arti_wrapper::ProxyProbe::Alive;
                    let _ = tx.send((index, alive)).await;
                });
            }
            Err(_) => {
                let _ = tx.try_send((index, false));
            }
        }
    }
    drop(tx);

    let mut verdicts = vec![None; members.len()];
    for target in 0..members.len() {
        let alive = loop {
            if let Some(alive) = verdicts[target].take() {
                break alive;
            }
            match rx.recv().await {
                Some((index, alive)) if index == target => break alive,
                Some((index, alive)) => verdicts[index] = Some(alive),
                None => break false,
            }
        };
        if alive {
            info!(
                member = target,
                "main Tor client uses this pre proxy pool member"
            );
            return Ok(&members[target]);
        }
    }
    bail!("no pre_proxies member answered the startup handshake check")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_external_override_rejected_for_pt_but_plain_is_unchanged() {
        let mut cfg = Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.warm_pool.enabled = false;
        let external = std::ffi::OsStr::new("external-pt");
        cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
        let plain = restricted_owner_settings_with_override(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            Some(external),
            &crate::pt::PtBinary::Environment,
        )
        .unwrap();
        assert!(plain.pt_binary.is_none());
        assert!(!plain.stock_pt_proxy);
        cfg.bridges.lines.push(
            "obfs4 8.8.4.4:443 2222222222222222222222222222222222222222 cert=AAA iat-mode=0".into(),
        );
        assert!(restricted_owner_settings_with_override(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            Some(external),
            &crate::pt::PtBinary::Environment
        )
        .is_err());
        let current = std::env::current_exe().unwrap();
        assert!(restricted_owner_settings_with_override(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            Some(current.as_os_str()),
            &crate::pt::PtBinary::Environment
        )
        .is_err());
        let stock = restricted_owner_settings_with_override(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            None,
            &crate::pt::PtBinary::Environment,
        )
        .unwrap();
        assert!(stock.stock_pt_proxy);
        assert_eq!(stock.pt_binary, Some(current));
    }

    #[test]
    fn restricted_owner_rejects_unknown_raw_transport_before_filtering() {
        let mut cfg = Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.warm_pool.enabled = false;
        cfg.bridges.lines = vec![
            "8.8.8.8:443 1111111111111111111111111111111111111111".into(),
            "unknownpt [2001:db8::20]:443 2222222222222222222222222222222222222222".into(),
        ];
        assert!(restricted_owner_settings(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            &crate::pt::PtBinary::Environment
        )
        .is_err());
    }

    #[test]
    fn restricted_owner_template_rejects_unusable_bridges() {
        let mut cfg = Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.warm_pool.enabled = false;
        cfg.bridges.lines.clear();
        assert!(restricted_owner_settings(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            &crate::pt::PtBinary::Environment
        )
        .is_err());
        cfg.bridges.lines.push("not a bridge".into());
        assert!(restricted_owner_settings(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            &crate::pt::PtBinary::Environment
        )
        .is_err());

        let filtered = "[2001:db8::20]:443 2222222222222222222222222222222222222222";
        assert!(filtered.parse::<BridgeLine>().is_ok());
        cfg.bridges.lines = vec![filtered.into()];
        let parsed = cfg.bridges.parsed().unwrap();
        assert!(parsed.bridges.is_empty());
        assert_eq!(parsed.rejected, 1);
        assert!(restricted_owner_settings(
            &cfg,
            std::path::Path::new("tor-socks5.ktav"),
            &crate::pt::PtBinary::Environment
        )
        .is_err());

        let accepted = [
            "192.0.2.20:443 2222222222222222222222222222222222222222",
            "8.8.8.8:443 3333333333333333333333333333333333333333",
            "[2606:4700:4700::1111]:443 4444444444444444444444444444444444444444",
        ];
        let expected: Vec<BridgeLine> = accepted.iter().map(|line| line.parse().unwrap()).collect();
        for (line, bridge) in accepted.iter().zip(&expected) {
            cfg.bridges.lines = vec![(*line).into()];
            assert_eq!(
                restricted_owner_settings(
                    &cfg,
                    std::path::Path::new("tor-socks5.ktav"),
                    &crate::pt::PtBinary::Environment
                )
                .unwrap()
                .bridges,
                vec![bridge.clone()]
            );
        }
        cfg.bridges.lines = std::iter::once(filtered)
            .chain(accepted.iter().copied())
            .map(String::from)
            .collect();
        assert_eq!(
            restricted_owner_settings(
                &cfg,
                std::path::Path::new("tor-socks5.ktav"),
                &crate::pt::PtBinary::Environment
            )
            .unwrap()
            .bridges,
            expected
        );
    }

    /// H11 acceptance: the owner template resolves the PT binary through the
    /// shared `pt::resolve_pt_binary` (same info! lines and SDK14 test
    /// observer as `build_tor_settings`). An explicit policy resolves the
    /// host's PT executable but is rejected for the pre route (PT routing
    /// through a pre proxy is only guaranteed with the stock proxy); the
    /// default `Environment` policy keeps the pre-H11 behaviour (current
    /// process executable, stock PT proxy).
    #[tokio::test]
    async fn pt_policy_resolves_via_shared_helper_and_reports_to_sdk14_observer() {
        let mut cfg = Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.warm_pool.enabled = false;
        cfg.bridges.lines = vec![
            "obfs4 8.8.4.4:443 2222222222222222222222222222222222222222 cert=AAA iat-mode=0".into(),
        ];

        // Explicit policy: the resolution goes through the shared helper (the
        // observer sees the host's own PT executable), but the pre-route
        // template still rejects it: PT routing through a pre proxy is only
        // guaranteed with the bundled stock proxy.
        let helper = std::path::PathBuf::from("host-pt-helper");
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let error = crate::pt::SDK14_PT_OBSERVER
            .scope(("owner-settings", tx), async {
                restricted_owner_settings(
                    &cfg,
                    std::path::Path::new("tor-socks5.ktav"),
                    &crate::pt::PtBinary::Explicit(helper.clone()),
                )
                .expect_err("explicit PT must not pass the pre-route stock guarantee")
            })
            .await;
        assert!(error.to_string().contains("cannot guarantee routing"));
        assert_eq!(rx.recv().await, Some(("owner-settings", helper)));

        // Environment policy: unchanged resolution, still reported.
        let exe = std::env::current_exe().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let settings = crate::pt::SDK14_PT_OBSERVER
            .scope(("owner-settings", tx), async {
                restricted_owner_settings(
                    &cfg,
                    std::path::Path::new("tor-socks5.ktav"),
                    &crate::pt::PtBinary::Environment,
                )
                .unwrap()
            })
            .await;
        assert_eq!(settings.pt_binary, Some(exe.clone()));
        assert!(settings.stock_pt_proxy);
        assert_eq!(rx.recv().await, Some(("owner-settings", exe)));
    }

    const ALIVE: &[u8] = &[5, 0];
    const NOT_A_PROXY: &[u8] = b"HT";

    /// A loopback proxy that answers every SOCKS5 greeting with `reply`.
    async fn fake_proxy(
        reply: &'static [u8],
    ) -> (proxy_config::Socks5Endpoint, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap().to_string().parse().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut peer, _)) = listener.accept().await {
                let mut greeting = [0u8; 8];
                let _ = peer.read(&mut greeting).await;
                let _ = peer.write_all(reply).await;
                let _ = peer.shutdown().await;
            }
        });
        (endpoint, task)
    }

    /// ROLLBACK THAT FAILS THIS: dropping the `sole_member` shortcut sends
    /// the only member through the probe, which never gets an answer from a
    /// listener that does not accept, so the call fails.
    #[tokio::test]
    async fn a_sole_member_is_taken_without_a_probe() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let member: proxy_config::Socks5Endpoint =
            silent.local_addr().unwrap().to_string().parse().unwrap();
        let pool = proxy_config::ProxyPool::new(vec![member.clone()]).unwrap();
        assert_eq!(select_anchor(&pool).await.unwrap(), &member);
    }

    /// ROLLBACK THAT FAILS THIS: taking the first member without probing, or
    /// the last answering member (`rposition`), picks the wrong endpoint.
    #[tokio::test]
    async fn the_first_answering_member_in_configuration_order_is_the_anchor() {
        let (dead, _dead) = fake_proxy(NOT_A_PROXY).await;
        let (first, _first) = fake_proxy(ALIVE).await;
        let (second, _second) = fake_proxy(ALIVE).await;
        let pool = proxy_config::ProxyPool::new(vec![dead, first.clone(), second]).unwrap();
        assert_eq!(select_anchor(&pool).await.unwrap(), &first);
    }

    /// ROLLBACK THAT FAILS THIS: falling back to the first member when none
    /// answers hides a pool that is down as a later bootstrap failure.
    #[tokio::test]
    async fn a_pool_where_no_member_answers_is_an_error() {
        let (first, _first) = fake_proxy(NOT_A_PROXY).await;
        let (second, _second) = fake_proxy(NOT_A_PROXY).await;
        let pool = proxy_config::ProxyPool::new(vec![first, second]).unwrap();
        let error = select_anchor(&pool).await.unwrap_err();
        assert!(
            error.to_string().contains("no pre_proxies member answered"),
            "{error}"
        );
    }

    /// The production settings builder bootstraps the main client through
    /// the probed anchor, not through the first configured member.
    ///
    /// ROLLBACK THAT FAILS THIS: setting `pre_endpoint` from the first pool
    /// member (or not setting it) fails the endpoint comparison.
    #[tokio::test]
    async fn the_settings_builder_uses_the_selected_anchor_as_the_pre_endpoint() {
        let (dead, _dead) = fake_proxy(NOT_A_PROXY).await;
        let (alive, _alive) = fake_proxy(ALIVE).await;
        let mut cfg = Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.warm_pool.enabled = false;
        cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
        cfg.pre_proxies = Some(proxy_config::ProxyPool::new(vec![dead, alive.clone()]).unwrap());
        let settings =
            crate::tor_setup::build_tor_settings(&cfg, std::path::Path::new("tor-socks5.ktav"))
                .await
                .unwrap();
        assert!(
            settings.pre_endpoint
                == Some(arti_wrapper::Socks5PreEndpoint::from_pool_member(&alive))
        );
    }

    /// ROLLBACK THAT FAILS THIS: `join_all` waits for every member, including
    /// a dead one that only times out at `ANCHOR_PROBE_TIMEOUT`, before
    /// returning the already-verified first member.
    #[tokio::test(start_paused = true)]
    async fn a_fast_first_pool_member_and_a_dead_later_one_select_at_once() {
        let alive: proxy_config::Socks5Endpoint = "127.0.0.1:1080".parse().unwrap();
        let dead: proxy_config::Socks5Endpoint = "127.0.0.1:1081".parse().unwrap();
        let fast_endpoint = alive.clone();
        let pool = proxy_config::ProxyPool::new(vec![alive.clone(), dead]).unwrap();

        let started = tokio::time::Instant::now();
        let selected = tokio::time::timeout(
            Duration::from_secs(1),
            select_anchor_with(&pool, move |member, _deadline| {
                let is_fast = *member == fast_endpoint;
                async move {
                    if is_fast {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        arti_wrapper::ProxyProbe::Alive
                    } else {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        arti_wrapper::ProxyProbe::Alive
                    }
                }
            }),
        )
        .await
        .expect("select_anchor_with must not wait for the slow member")
        .unwrap();
        assert_eq!(selected, &alive);
        assert!(
            started.elapsed() < ANCHOR_PROBE_TIMEOUT,
            "elapsed {:?} should be below {:?}",
            started.elapsed(),
            ANCHOR_PROBE_TIMEOUT
        );
    }
}
