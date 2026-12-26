use super::*;

/// Absolute deadline for SOCKS5 or HTTP CONNECT detection, framing and auth,
/// including blocking password verification. Never renewed on partial progress.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(30);

/// Narrow the startup pool to the user's preferred transport, if they set one.
///
/// Blocking is transport-specific: a network that fingerprints obfs4 and kills
/// its streams routinely lets webtunnel through untouched, since webtunnel is
/// ordinary HTTPS to a real web server. Honouring the preference here — before
/// the health ranking — keeps the choice meaningful even when the background
/// pool is dominated by the other transport.
///
/// A preference rather than a filter, but only in one direction: matching
/// nothing falls back to the full list, since asking for a transport the pool
/// does not contain should not amount to asking for nothing. A preference whose
/// bridges all turn out to be dead is deliberately *not* rescued — which
/// transport a network actually permits is what the setting exists to reveal,
/// so that failure is reported rather than papered over.
pub(super) fn preferred_transport_bridges(
    configured: &[BridgeLine],
    bridge_health: &BridgeHealthContext,
) -> Vec<BridgeLine> {
    let Some(preferred) = bridge_health.bridges_cfg.preferred_transport() else {
        return configured.to_vec();
    };
    let matching: Vec<BridgeLine> = configured
        .iter()
        .filter(|bridge| bridge.transport.as_deref() == Some(preferred))
        .cloned()
        .collect();
    if matching.is_empty() {
        warn!(
            preferred,
            configured = configured.len(),
            "no bridge uses the preferred transport; using the full pool"
        );
        return configured.to_vec();
    }
    info!(
        preferred,
        matching = matching.len(),
        configured = configured.len(),
        "restricted startup pool to the preferred transport"
    );
    matching
}

/// Choose the small, latency-sensitive startup pool from the persisted bridge ranking.
///
/// `configured` is intentionally not reduced here: the watchdog still owns the complete
/// imported list and uses it as the background discovery/re-probe pool. A missing or stale
/// health store falls back to the first bounded slice; the caller performs a full probe only
/// when that slice produces no reachable bridge.
pub(super) fn select_active_probe_bridges(
    configured: &[BridgeLine],
    bridge_health: &BridgeHealthContext,
) -> Vec<BridgeLine> {
    let store_path = bridge_store_path(bridge_health.config_path.as_deref());
    let store = BridgeStore::load(store_path).ok();

    // Drop retired bridges before anything else looks at the list. They are
    // reachable by construction -- a retirement means the endpoint answers but
    // the relay's identity does not match the line -- so every reachability
    // check votes for them, and the short-pool shortcut below would hand them
    // straight back. Keep them if that would leave nothing at all: a pool of
    // known-bad bridges is still a better starting point than an empty one.
    let usable: Vec<BridgeLine> = match &store {
        Some(store) => {
            let live: Vec<BridgeLine> = configured
                .iter()
                .filter(|bridge| !store.is_retired(bridge))
                .cloned()
                .collect();
            if live.is_empty() {
                warn!(
                    configured = configured.len(),
                    "every configured bridge has been retired; using them anyway"
                );
                configured.to_vec()
            } else {
                if live.len() < configured.len() {
                    info!(
                        retired = configured.len() - live.len(),
                        remaining = live.len(),
                        "skipped retired bridges when choosing the active pool"
                    );
                }
                live
            }
        }
        None => configured.to_vec(),
    };

    if usable.len() <= MAX_ACTIVE_BRIDGES {
        return usable;
    }

    if let Some(store) = &store {
        // Ranks within `usable` rather than globally-then-intersect: see
        // `BridgeStore::healthiest_among`'s doc for why that distinction is the whole point --
        // a webtunnel-preferred `usable` ranked against the *global* top bridges would mostly
        // disappear behind a much larger obfs4 history.
        let ranked = store.healthiest_among(&usable, MAX_ACTIVE_BRIDGES);
        if !ranked.is_empty() {
            return ranked;
        }
    }

    usable.into_iter().take(MAX_ACTIVE_BRIDGES).collect()
}

/// Run [`select_active_probe_bridges`] without doing bridge-store I/O on a Tokio worker.
pub(super) async fn select_active_probe_bridges_async(
    configured: &[BridgeLine],
    bridge_health: &BridgeHealthContext,
) -> Vec<BridgeLine> {
    let configured = configured.to_vec();
    let fallback = configured.clone();
    let bridge_health = bridge_health.clone();
    match tokio::task::spawn_blocking(move || {
        select_active_probe_bridges(&configured, &bridge_health)
    })
    .await
    {
        Ok(selected) => selected,
        Err(error) => {
            warn!(error = %error, "bridge-store ranking task failed; using configured pool");
            fallback.into_iter().take(MAX_ACTIVE_BRIDGES).collect()
        }
    }
}

/// Persist a probe round's reachability outcome to the shared bridge-health store
/// (`<config-stem>.alive-bridges.log`, same file the CLI angel uses) and re-sort `alive` by
/// historical stability through `BridgeStore::rank_probe_round` (channel-proven count, then
/// `ok_count`, ties broken by latency) ahead of a bridge seen reachable
/// for the first time. Shared between the bootstrap-time probe in `engine_async`,
/// `stall_watchdog`'s periodic re-probe, and `nativeProbeBridgeTransport`'s on-demand probe --
/// all three need the identical persist-and-rank step, just with different cancellation/error
/// handling and triggers around the probe itself. Best-effort throughout: a missing or
/// unwritable store never fails the caller, it just forfeits the ranking boost for this round.
pub(crate) fn persist_and_rank_probe(
    all_bridges: &[BridgeLine],
    round: &mut bridge_probe::ProbeRound,
    bridge_health: &BridgeHealthContext,
) {
    // A bridge whose hostname would not resolve was never contacted, so this
    // round has nothing to say about it. Recording a failure would be recording
    // our own resolver's trouble against the bridge -- and, through the source
    // tally, against whoever supplied it.
    let measured: Vec<BridgeLine> = if round.unmeasured.is_empty() {
        all_bridges.to_vec()
    } else {
        let skip: HashSet<String> = round.unmeasured.iter().map(|b| b.to_string()).collect();
        all_bridges
            .iter()
            .filter(|b| !skip.contains(&b.to_string()))
            .cloned()
            .collect()
    };
    if !round.unmeasured.is_empty() {
        info!(
            unmeasured = round.unmeasured.len(),
            measured = measured.len(),
            "probe round left some bridges untested; their health is unchanged"
        );
    }

    let _store_write = bridge_store_write_lock();

    let store_path = bridge_store_path(bridge_health.config_path.as_deref());
    match BridgeStore::load(store_path.clone()) {
        Ok(mut store) => {
            let now = OffsetDateTime::now_utc();
            let fail_window = Duration::from_secs(
                bridge_health
                    .bridges_cfg
                    .fail_window_mins
                    .saturating_mul(60),
            );
            let pruned = store.note_probe_round(
                &measured,
                &round.alive,
                now,
                fail_window,
                bridge_health.bridges_cfg.max_fails,
                bridge_health.bridges_cfg.max_circuit_fails,
            );
            if !pruned.is_empty() {
                info!(
                    count = pruned.len(),
                    "bridges crossed max_fails/max_circuit_fails, pruning"
                );
                record_pruned_bridges(pruned);
            }
            if let Err(e) = store.save() {
                warn!(path = %store_path.display(), error = %e, "could not persist bridge health store");
            }
            store.rank_probe_round(&mut round.alive);
        }
        Err(e) => {
            warn!(path = %store_path.display(), error = %e, "could not load bridge health store");
        }
    }
}

/// Persist a probe round on Tokio's blocking pool and join the job before returning.
pub(crate) async fn persist_and_rank_probe_async(
    all_bridges: &[BridgeLine],
    round: &mut bridge_probe::ProbeRound,
    bridge_health: &BridgeHealthContext,
) {
    let all_bridges = all_bridges.to_vec();
    let bridge_health = bridge_health.clone();
    let original = round.clone();
    let job = tokio::task::spawn_blocking(move || {
        let mut round = original;
        persist_and_rank_probe(&all_bridges, &mut round, &bridge_health);
        round
    });
    match job.await {
        Ok(updated) => *round = updated,
        Err(error) => warn!(error = %error, "bridge-store probe persistence task failed"),
    }
}

/// Android resolves the bridge store itself: without a config path it keeps
/// the historical default next to the working directory (the SDK crates no
/// longer have such a fallback).
pub(crate) fn bridge_store_path(config_path: Option<&std::path::Path>) -> std::path::PathBuf {
    match config_path {
        Some(path) => BridgeStore::resolve_path(path),
        None => std::path::PathBuf::from("tor-socks5.alive-bridges.log"),
    }
}

/// Path for the on-disk DNS fallback cache, next to the config file --
/// same sibling-file convention as `active_bridges_path` in `lib.rs`.
pub(super) fn dns_cache_path(config_path: Option<&std::path::Path>) -> std::path::PathBuf {
    match config_path {
        Some(cfg) => {
            let dir = cfg.parent().unwrap_or_else(|| std::path::Path::new("."));
            let stem = cfg
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "tor-socks5".to_string());
            dir.join(format!("{stem}.dns-cache"))
        }
        None => std::path::PathBuf::from("tor-socks5.dns-cache"),
    }
}

/// Persist the PT-channel rotation signal without confusing it with an
/// end-to-end circuit success or a plain TCP probe.
/// A source must have offered this many bridges before its yield is judged.
/// Below it, a run of bad luck is indistinguishable from a dead collector.
pub(super) const SOURCE_MIN_SAMPLE: usize = 40;

/// How often a barren source is retried anyway. Collectors do resume, and a
/// source struck off permanently could never prove it.
pub(super) const BARREN_SOURCE_RETRY_EVERY: u32 = 6;

/// Labels of sources worth skipping this round.
///
/// Barren means "has supplied a meaningful number of bridges and not one of
/// them was ever reachable" — the state a collector reaches when it stops
/// regenerating, which no fetch-level check can see because it keeps answering
/// HTTP 200 with a full list. Skipping is periodic rather than permanent so a
/// revived collector re-earns its place on its own.
pub(super) fn barren_sources(bridge_health: &BridgeHealthContext, round: u32) -> HashSet<String> {
    if round.is_multiple_of(BARREN_SOURCE_RETRY_EVERY) {
        return HashSet::new();
    }
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let Ok(store) = BridgeStore::load(path) else {
        return HashSet::new();
    };
    let barren: HashSet<String> = store
        .source_summary()
        .into_iter()
        .filter(|s| s.is_barren(SOURCE_MIN_SAMPLE))
        .map(|s| s.label)
        .collect();
    if !barren.is_empty() {
        info!(
            skipped = barren.len(),
            "watchdog: skipping sources that have yielded no reachable bridge"
        );
    }
    barren
}

/// Read source health on Tokio's blocking pool and join the job before returning.
pub(super) async fn barren_sources_async(
    bridge_health: &BridgeHealthContext,
    round: u32,
) -> HashSet<String> {
    let bridge_health = bridge_health.clone();
    match tokio::task::spawn_blocking(move || barren_sources(&bridge_health, round)).await {
        Ok(sources) => sources,
        Err(error) => {
            warn!(error = %error, "bridge-store source-health task failed");
            HashSet::new()
        }
    }
}

/// Read the circuit-verification queue on Tokio's blocking pool and join the job.
pub(super) async fn needing_circuit_verification_async(
    bridge_health: &BridgeHealthContext,
) -> Vec<BridgeLine> {
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let job = tokio::task::spawn_blocking(move || {
        BridgeStore::load(path).map(|store| {
            store.needing_circuit_verification(
                OffsetDateTime::now_utc(),
                CIRCUIT_VERIFY_MAX_AGE,
                CIRCUIT_VERIFY_BATCH,
                |_| true,
            )
        })
    });
    match job.await {
        Ok(Ok(due)) => due,
        Ok(Err(error)) => {
            warn!(error = %error, "circuit-verify: failed to load bridge store");
            Vec::new()
        }
        Err(error) => {
            warn!(error = %error, "circuit-verify: bridge-store load task failed");
            Vec::new()
        }
    }
}

/// Credit each source with the bridges it supplied, so a collector can later be
/// judged by what it yields rather than by whether its fetch returned 200.
pub(super) fn persist_bridge_sources(
    outcomes: &[bridge_fetcher::FetchOutcome],
    bridge_health: &BridgeHealthContext,
) {
    if outcomes.iter().all(|o| o.bridges.is_empty()) {
        return;
    }
    let _store_write = bridge_store_write_lock();
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let mut store = match BridgeStore::load(path) {
        Ok(store) => store,
        Err(error) => {
            warn!(error = %error, "could not load bridge health store for source attribution");
            return;
        }
    };
    #[cfg(test)]
    run_store_test_hook("persist_bridge_sources:after_load");
    let now = OffsetDateTime::now_utc();
    for outcome in outcomes {
        for bridge in &outcome.bridges {
            store.note_source_at(bridge, &outcome.label, now);
        }
    }
    #[cfg(test)]
    run_store_test_hook("persist_bridge_sources:before_save");
    if let Err(error) = store.save() {
        warn!(error = %error, "could not persist bridge source attribution");
    }
}

/// Persist source attribution on Tokio's blocking pool and join the job before returning.
pub(super) async fn persist_bridge_sources_async(
    outcomes: Vec<bridge_fetcher::FetchOutcome>,
    bridge_health: &BridgeHealthContext,
) {
    let bridge_health = bridge_health.clone();
    if let Err(error) = tokio::task::spawn_blocking(move || {
        persist_bridge_sources(&outcomes, &bridge_health);
    })
    .await
    {
        warn!(error = %error, "bridge-store source persistence task failed");
    }
}

/// Outcome of [`cold_start_rescue_fetch`]: either a (possibly still empty)
/// set of newly-alive bridges, or an early exit because the caller asked to
/// stop while the rescue fetch was in flight.
pub(super) enum ColdStartRescue {
    Alive(Vec<(BridgeLine, Duration)>),
    StopRequested,
}

/// True cold start: every configured bridge (active slice and, where tried,
/// the full background pool) failed its TCP probe, and there is no
/// `TorTunnel` yet to route a normal auto-fetch through — `bridge_fetcher`'s
/// usual path requires one. Without this, a fresh install (or a health store
/// wiped by all-dead bridges) can never recover on its own: `auto_fetch`
/// exists specifically for this, but the watchdog's version of it only runs
/// after a tunnel is already up.
///
/// Fetches the configured collateral-freedom sources directly (no Tor,
/// hostnames resolved through `bridge-probe`'s DoH pool -- see
/// `bridge_fetcher::fetch_all_direct`), persists source attribution the same
/// way the watchdog's own auto-fetch does, and queues only strict-probe
/// successes for Kotlin to save. Returns an empty `Alive` set (not an
/// error) when `auto_fetch` is disabled, no sources are configured, or the
/// rescue fetch itself turns up nothing reachable -- the caller already
/// knows how to fail on an empty set.
pub(super) async fn cold_start_rescue_fetch(
    bridge_health: &BridgeHealthContext,
    stop_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> ColdStartRescue {
    if !bridge_health.bridges_cfg.auto_fetch || bridge_health.bridges_cfg.sources.is_empty() {
        return ColdStartRescue::Alive(Vec::new());
    }

    info!(
        "no configured bridge is reachable; attempting a direct (non-Tor) fetch of fresh \
         bridges before giving up"
    );

    let sources: Vec<bridge_fetcher::Source> = bridge_health
        .bridges_cfg
        .sources
        .iter()
        .map(|s| bridge_fetcher::Source {
            label: s.label.clone(),
            url: s.url.clone(),
            headers: s.headers.clone(),
            cookies: s.cookies.clone(),
            allow_credentials_cross_origin: s.allow_credentials_cross_origin,
        })
        .collect();
    let max_body_bytes = bridge_health
        .bridges_cfg
        .max_body_mib
        .saturating_mul(1024 * 1024);

    let (fetched, outcomes) = tokio::select! {
        biased;
        _ = stop_rx.changed() => return ColdStartRescue::StopRequested,
        result = bridge_fetcher::fetch_all_direct(&sources, bridge_health.resolver_policy, AUTO_FETCH_TIMEOUT, max_body_bytes) => result,
    };
    for outcome in &outcomes {
        if let Some(err) = &outcome.error {
            warn!(label = %outcome.label, error = %err, "cold-start rescue fetch source failed");
        } else {
            info!(
                label = %outcome.label,
                bridges = outcome.bridges_extracted,
                "cold-start rescue fetch source OK"
            );
        }
    }
    persist_bridge_sources_async(outcomes, bridge_health).await;
    let (unique, duplicates) = bridge_fetcher::dedup_bridges(fetched);
    info!(
        unique = unique.len(),
        duplicates, "cold-start rescue fetch complete"
    );
    if unique.is_empty() {
        return ColdStartRescue::Alive(Vec::new());
    }
    let mut round = tokio::select! {
        biased;
        _ = stop_rx.changed() => return ColdStartRescue::StopRequested,
        round = probe_auto_fetched(unique.clone(), Duration::from_secs(5), bridge_health) => match round {
            Some(round) => round,
            None => return ColdStartRescue::Alive(Vec::new()),
        },
    };
    persist_and_rank_probe_async(&unique, &mut round, bridge_health).await;
    ColdStartRescue::Alive(std::mem::take(&mut round.alive))
}

pub(super) fn persist_warm_results(pool: &WarmPool, bridge_health: &BridgeHealthContext) {
    if pool.warmed.is_empty() && pool.retired.is_empty() {
        return;
    }
    let _store_write = bridge_store_write_lock();
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let mut store = match BridgeStore::load(path) {
        Ok(store) => store,
        Err(error) => {
            warn!(error = %error, "could not load bridge health store for warm pool");
            return;
        }
    };
    #[cfg(test)]
    run_store_test_hook("persist_warm_results:after_load");
    let now = OffsetDateTime::now_utc();
    for (bridge, _) in &pool.warmed {
        store.note_channel_success_at(bridge, now);
    }
    // Retiring is the only way a stale bridge line ever leaves the pool: it
    // stays reachable, so probing keeps voting for it, and the ranking keeps
    // promoting it.
    for bridge in &pool.retired {
        store.note_permanent_failure_at(bridge, now);
    }
    if let Err(error) = store.save() {
        warn!(error = %error, "could not persist bridge rotation ranking");
    }
}

/// Persist warm-pool results on Tokio's blocking pool and join the job before returning.
pub(super) async fn persist_warm_results_async(
    pool: &WarmPool,
    bridge_health: &BridgeHealthContext,
) {
    let pool = WarmPool {
        warmed: pool.warmed.clone(),
        retired: pool.retired.clone(),
    };
    let bridge_health = bridge_health.clone();
    if let Err(error) = tokio::task::spawn_blocking(move || {
        persist_warm_results(&pool, &bridge_health);
    })
    .await
    {
        warn!(error = %error, "bridge-store warm persistence task failed");
    }
}

/// Persist the background circuit-verify tick's results. Every completed attempt stamps
/// `last_verification_attempt` (`BridgeStore::note_verification_attempt_at`) so a failed
/// end-to-end check still advances the due queue instead of starving the rest of the pool;
/// only successes additionally record a verification (`BridgeStore::note_circuit_verified_at`),
/// mirroring the CLI side (`apps/socks5-proxy/src/bridge_verifier.rs`). A failed check does
/// not demote the bridge or bump any failure counter -- a single timeout is routine (see
/// `verify_bridges_sequential`'s doc) rather than proof the bridge is actually bad.
pub(super) fn persist_circuit_verify_results(
    results: &[(BridgeLine, bool)],
    bridge_health: &BridgeHealthContext,
) {
    if results.is_empty() {
        return;
    }
    let _store_write = bridge_store_write_lock();
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let mut store = match BridgeStore::load(path) {
        Ok(store) => store,
        Err(error) => {
            warn!(error = %error, "circuit-verify: could not load bridge health store");
            return;
        }
    };
    let now = OffsetDateTime::now_utc();
    for (bridge, ok) in results {
        // Every entry in `results` is a completed check: `verify_bridges_sequential`'s
        // collector runs only after `check_one_bridge` returns, never for a bridge whose
        // attempt was skipped or cancelled. Stamping the attempt on failures too is what
        // advances `needing_circuit_verification`'s due ranking (`last_verification_attempt`
        // first, `last_verified` fallback) -- without it the first B channel-proven bridges
        // with persistently failing checks stay the first B candidates on every watchdog
        // tick, starving the rest of the pool. A failed attempt neither demotes the bridge
        // nor bumps any failure counter: a single timeout is routine (see
        // `verify_bridges_sequential`'s doc), not proof the bridge is actually bad.
        store.note_verification_attempt_at(bridge, now);
        if *ok {
            store.note_circuit_verified_at(bridge, now);
        }
    }
    if let Err(error) = store.save() {
        warn!(error = %error, "circuit-verify: could not persist results");
    }
}

/// Persist circuit-verification results on Tokio's blocking pool and join the job.
pub(super) async fn persist_circuit_verify_results_async(
    results: &[(BridgeLine, bool)],
    bridge_health: &BridgeHealthContext,
) {
    let results = results.to_vec();
    let bridge_health = bridge_health.clone();
    if let Err(error) = tokio::task::spawn_blocking(move || {
        persist_circuit_verify_results(&results, &bridge_health);
    })
    .await
    {
        warn!(error = %error, "bridge-store circuit persistence task failed");
    }
}

/// SOCKS5 / HTTP CONNECT accept loop.
///
/// Accepts connections, acquires a semaphore permit, spawns a task per connection.
/// Each task:
/// 1. Detects and authenticates SOCKS5 or HTTP CONNECT (passwords when configured).
/// 2. Connects through Tor.
/// 3. Sends success reply.
/// 4. Bidirectionally copies data.
///
/// All errors are logged and swallowed; individual connection failures don't
/// crash the loop. Accept errors are also treated as transient and retried
/// after `ACCEPT_ERROR_BACKOFF`.
pub(super) async fn accept_loop<C>(
    listener: &TcpListener,
    tunnel: C,
    permits: Arc<Semaphore>,
    policy: ConnectionPolicy,
) -> Result<()>
where
    C: EgressConnector + Clone + Send + 'static,
{
    loop {
        // Accept a new connection; any accept error is treated as transient —
        // log it, back off, and retry instead of tearing down the engine.
        let (client, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                error!(?e, "accept failed; retrying in {ACCEPT_ERROR_BACKOFF:?}");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };

        // Глобальный ingress-ACL: запрещённому пиру — drop без ответных байт,
        // без permit и без клонов туннеля/бекенд-работы.
        if !policy.allowed_clients.allows(peer.ip()) {
            debug!(%peer, "client rejected by security.client_access.allowed_clients");
            drop(client);
            continue;
        }

        // Acquire a permit before spawning (bounds task growth)
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .expect("semaphore not closed");

        // Spawn a task for this connection
        let tunnel = tunnel.clone();
        let auth = policy.auth_state.clone();
        let block_onion = policy.block_onion;
        tokio::spawn(async move {
            // Permit is moved into the task and dropped on exit
            let _permit = permit;

            debug!(%peer, "new SOCKS5 connection");

            match handle_connection(client, peer.ip(), tunnel, auth, block_onion).await {
                Ok(()) => {
                    debug!(%peer, "connection closed normally");
                }
                Err(e) => {
                    // Classify and log at appropriate level
                    let error_str = format!("{:#}", e);
                    if error_str.contains("handshake")
                        || error_str.contains("reset")
                        || error_str.contains("broken pipe")
                    {
                        debug!(%peer, error = %error_str, "connection error (client-side)");
                    } else {
                        warn!(%peer, error = %error_str, "connection error");
                    }
                }
            }
        });
    }
}

pub(super) async fn handle_connection<C: EgressConnector + Clone>(
    client: TcpStream,
    peer: std::net::IpAddr,
    tunnel: C,
    auth: Option<Arc<AuthState>>,
    block_onion: bool,
) -> Result<()> {
    let result =
        handle_connection_with_egress(client, peer, auth, block_onion, tunnel.clone()).await;
    drop(tunnel);
    result
}

/// Private static-dispatch seam: RPITIT + Send, without a boxed connection future.
pub(super) trait EgressConnector: Send {
    /// `account_post` is the admitted account's post pool setting; `None` means it inherits.
    fn open_egress(
        self,
        target: HostPort<'_>,
        account_post: Option<&PoolOverride>,
    ) -> impl std::future::Future<
        Output = Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>,
    > + Send;
}

/// cancel-safe: NO — framing, replies, pipeline write_all and relay may be partial.
/// Every error is terminal: owned streams drop; never retry or send a second reply.
pub(super) async fn handle_connection_with_egress<S, C>(
    mut client: S,
    peer: std::net::IpAddr,
    auth: Option<Arc<AuthState>>,
    block_onion: bool,
    connect: C,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    C: EgressConnector,
{
    use tokio::io::AsyncWriteExt;

    // Handshake, then admission: the account's ACL and route come from one
    // admitted snapshot that is held until the connection is established.
    let proto_auth = auth.clone().map(|state| Arc::new(AuthStateVerifier(state)));
    let deadline = tokio::time::Instant::now() + HANDSHAKE_DEADLINE;
    let (mut req, proof) = socks5_proto::accept_verified(&mut client, deadline, proto_auth)
        .await
        .map_err(|error| match error {
            socks5_proto::VerifiedError::Handshake(error) => anyhow::Error::new(error),
            other => anyhow::Error::new(other),
        })
        .context("client handshake")?
        .into_parts();
    let lease = match (auth.as_deref(), proof.as_ref()) {
        (Some(state), Some(proof)) => {
            match tokio::time::timeout_at(deadline, state.admit(proof))
                .await
                .map_err(|_| anyhow::Error::new(ServerError::Deadline))
                .context("client handshake")?
            {
                Some(lease) => Some(lease),
                None => {
                    req.reply(&mut client, Reply::Forbidden).await.ok();
                    return Ok(());
                }
            }
        }
        (None, None) => None,
        // Auth without a proof or a proof without auth: fail closed.
        _ => {
            req.reply(&mut client, Reply::Forbidden).await.ok();
            return Ok(());
        }
    };
    let target = HostPort::parse(req.target()).context("invalid SDK target authority")?;
    if !onion_destination_allowed(target.host, block_onion) {
        info!(host = ?target.host, port = target.port, "rejecting onion destination by local policy");
        req.reply(&mut client, Reply::Forbidden)
            .await
            .context("failed to send onion policy reply")?;
        return Ok(());
    }

    // Per-user client ACL from the admitted snapshot; peer is the real socket
    // address. Auth off: no lease, no restriction. Denied before any egress.
    let user_allowed = match lease.as_ref().and_then(|lease| lease.allowed_clients()) {
        Some(acl) => acl.allows(peer),
        None => true,
    };
    if !user_allowed {
        info!(%peer, "rejecting connection by user allowed_clients policy");
        req.reply(&mut client, Reply::Forbidden)
            .await
            .context("failed to send user ACL policy reply")?;
        return Ok(());
    }

    let account_post = lease.as_ref().and_then(|lease| lease.post_proxies());
    let opened = connect.open_egress(target, account_post).await;
    drop(lease);
    let mut upstream = match opened {
        Ok(stream) => stream,
        Err(error) => {
            req.reply(&mut client, Reply::GeneralFailure)
                .await
                .context("failed to send upstream failure reply")?;
            return Err(error);
        }
    };
    req.reply(&mut client, Reply::Established)
        .await
        .context("failed to send tunnel reply")?;
    let pipeline = req.take_pipeline();
    upstream
        .write_all(&pipeline)
        .await
        .context("pipeline relay failed")?;
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .context("data relay failed")?;
    Ok(())
}

/// One absolute deadline covers detection, authentication and request framing.
/// cancel-safe: NO — SDK partial I/O is terminal; caller must discard the stream.
#[cfg(test)]
pub(super) async fn accept_with_deadline<S>(
    stream: &mut S,
    auth: Option<Arc<dyn socks5_proto::PasswordVerifier>>,
) -> std::result::Result<IncomingRequest, ServerError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    socks5_proto::accept(
        stream,
        tokio::time::Instant::now() + HANDSHAKE_DEADLINE,
        auth,
    )
    .await
}

pub(super) fn onion_destination_allowed(host: &str, block_onion: bool) -> bool {
    !block_onion || !socks5_proto::is_onion(host)
}

/// Helper: set the global status from the engine thread.
///
/// Poisoning-tolerant (`into_inner`): a panicked holder must not brick
/// status updates forever — readers/writers share the recovery policy.
pub(super) fn set_final_status(status: EngineStatus) {
    use crate::get_status;
    *get_status().lock().unwrap_or_else(|p| p.into_inner()) = status;
}

/// The running engine's `TorTunnel`, shared with `nativeRefreshBridges`
/// (`lib.rs`) so it can fetch fresh bridge lists over the already-live
/// circuit -- `bridge_fetcher::fetch_all` requires an established
/// `TorTunnel` and has no direct (non-Tor) fetch path, so this can only
/// ever do anything while the engine is `On`. `None` whenever the engine
/// isn't in that state (not started yet, still bootstrapping, or tearing
/// down -- see the `set_current_tunnel(None)` call just before teardown in
/// `engine_async`).
/// Serializes the whole load→mutate→save cycle on the shared bridge-health
/// store across every writer. Each writer used to work on its own
/// `BridgeStore::load` snapshot, so the last `save()` silently dropped every
/// observation the other writers had made in the meantime — probe rounds,
/// source attribution, warm-pool results, circuit verifications, and JNI
/// `nativeNoteBridgeSource` attributions can all overlap: the watchdog's
/// circuit-verify tick persists from a separate spawned task, and
/// `nativeNoteBridgeSource` is called on arbitrary Kotlin threads. One
/// process = one Android engine = one store path, so a single process-wide
/// critical section is deliberate, not laziness. The guard must not be held
/// across an `.await` — every current writer is a plain sync fn.
pub(super) static BRIDGE_STORE_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Acquire the store's critical section: hold from before `BridgeStore::load`
/// until after `save()` returns.
pub(crate) fn bridge_store_write_lock() -> std::sync::MutexGuard<'static, ()> {
    BRIDGE_STORE_WRITE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Test-only hook letting a test freeze a writer mid-critical-section
/// (deterministic, channel-driven regression coverage for the shared store
/// lock). Compiles away in non-test builds.
#[cfg(test)]
type StoreHook = std::sync::Arc<dyn Fn(&'static str) + Send + Sync>;

#[cfg(test)]
static STORE_TEST_HOOK: Mutex<Option<StoreHook>> = Mutex::new(None);

#[cfg(test)]
static STORE_TEST_SERIAL: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(super) fn set_store_test_hook(hook: Option<StoreHook>) {
    *STORE_TEST_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = hook;
}

#[cfg(test)]
pub(super) fn lock_store_test_serial() -> std::sync::MutexGuard<'static, ()> {
    STORE_TEST_SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

#[cfg(test)]
fn run_store_test_hook(site: &'static str) {
    // Clone the Arc out and call it WITHOUT holding the registry lock:
    // the hook itself blocks on a channel while a writer's critical
    // section is frozen; another writer must still be able to run_hook.
    let hook = STORE_TEST_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    if let Some(hook) = hook {
        hook(site);
    }
}

pub(super) static CURRENT_TUNNEL: OnceLock<Mutex<Option<TorTunnel>>> = OnceLock::new();

pub(super) fn set_current_tunnel(tunnel: Option<TorTunnel>) {
    *CURRENT_TUNNEL
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = tunnel;
}

/// Cheap `TorTunnel` clone (see [`TorTunnel::clone`]'s use in `accept_loop`)
/// of the currently running engine's tunnel, or `None` if the engine isn't
/// `On` right now.
pub(crate) fn get_current_tunnel() -> Option<TorTunnel> {
    CURRENT_TUNNEL
        .get()?
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

/// Bridges `persist_and_rank_probe` has pruned (crossed `max_fails`/`max_circuit_fails`)
/// since the last time Kotlin drained them via `nativeTakePrunedBridges`
/// (docs/plans/android-bridge-freshness-plan.md's Phase 1). `Prefs.bridgesList` on the Kotlin side
/// is the actual source of truth for what gets probed/bootstrapped next -- this is just the
/// handoff channel, mirroring `CURRENT_TUNNEL`'s pattern.
pub(super) static PRUNED_BRIDGES: OnceLock<Mutex<Vec<BridgeLine>>> = OnceLock::new();

pub(super) fn record_pruned_bridges(mut pruned: Vec<BridgeLine>) {
    if pruned.is_empty() {
        return;
    }
    PRUNED_BRIDGES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .append(&mut pruned);
}

/// Drain and return every bridge pruned since the last call. Called from the
/// `nativeTakePrunedBridges` JNI entry point (`lib.rs`).
pub(crate) fn take_pruned_bridges() -> Vec<BridgeLine> {
    let Some(lock) = PRUNED_BRIDGES.get() else {
        return Vec::new();
    };
    std::mem::take(&mut *lock.lock().unwrap_or_else(|p| p.into_inner()))
}

/// Bridges `stall_watchdog`'s auto-fetch has found (docs/plans/android-bridge-freshness-plan.md's
/// Phase 2) since the last time Kotlin drained them via `nativeTakeAutoFetchedBridges`. Same
/// handoff pattern as [`PRUNED_BRIDGES`] -- `stall_watchdog` has no access to
/// `Prefs.bridgesList`, only Kotlin does.
pub(super) static AUTO_FETCHED_BRIDGES: OnceLock<Mutex<Vec<BridgeLine>>> = OnceLock::new();

/// cancel-safe: a cancelled write may leave marks, but never queues candidates.
pub(super) async fn probe_auto_fetched(
    downloaded: Vec<BridgeLine>,
    timeout: Duration,
    health: &BridgeHealthContext,
) -> Option<bridge_probe::ProbeRound> {
    let round =
        bridge_probe::probe_public_round_with_policy(downloaded, timeout, health.resolver_policy)
            .await;
    if let Err(error) = publish_round(&AUTO_FETCHED_BRIDGES, &round, health).await {
        warn!(%error, "withholding downloads without bridge origins");
        return None;
    }
    Some(round)
}

pub(super) async fn publish_round(
    queue: &OnceLock<Mutex<Vec<BridgeLine>>>,
    round: &bridge_probe::ProbeRound,
    health: &BridgeHealthContext,
) -> Result<()> {
    let live = round.alive.iter().map(|(b, _)| b.clone()).collect();
    let saved =
        mark_downloads(health.config_path.clone(), health.bridges_cfg.clone(), live).await?;
    if saved.is_empty() {
        return Ok(());
    }
    queue
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .extend(saved);
    Ok(())
}

/// Drain and return every bridge auto-fetched since the last call. Called from the
/// `nativeTakeAutoFetchedBridges` JNI entry point (`lib.rs`).
pub(crate) fn take_auto_fetched_bridges() -> Vec<BridgeLine> {
    let Some(lock) = AUTO_FETCHED_BRIDGES.get() else {
        return Vec::new();
    };
    std::mem::take(&mut *lock.lock().unwrap_or_else(|p| p.into_inner()))
}

#[cfg(test)]
#[path = "tests/engine_deadline_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/engine_acl_tests.rs"]
mod acl_tests;
