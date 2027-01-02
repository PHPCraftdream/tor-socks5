use super::runtime::unix_secs;
use super::*;

#[derive(Clone, Copy, Default)]
pub(super) struct SuccessSnapshot {
    pub(super) generation: u64,
    pub(super) instant: Option<tokio::time::Instant>,
}

/// Shared connection health, including monotonic evidence of recent success.
#[derive(Clone, Default)]
pub struct TorHealth {
    /// Unix-seconds of the last successful `TorTunnel::connect`. `0` until
    /// the first success — the watchdog substitutes the start time in that
    /// case so the stale window still elapses from boot, not from the epoch.
    last_success: Arc<AtomicU64>,
    success: Arc<Mutex<SuccessSnapshot>>,
    #[cfg(test)]
    pub(super) pending_pre: Arc<std::sync::OnceLock<Notify>>,
    #[cfg(test)]
    pub(super) force_unverified_heal: Arc<AtomicBool>,
    /// Monotonic count of `TorTunnel::connect` calls (success or failure).
    /// The watchdog compares deltas between ticks to tell "no traffic" from
    /// "circuits failing".
    attempts: Arc<AtomicU64>,
    /// Monotonic `RemoteNetworkTimeout` connect failures — circuit reached
    /// the exit but the exit went silent; a rebuild would not help.
    remote_timeout_count: Arc<AtomicU64>,
    /// Monotonic `TorAccessFailed` connect failures — guards down or
    /// unsuitable; a rebuild reproduces the same state.
    access_failed_count: Arc<AtomicU64>,
    /// Monotonic `TorNetworkTimeout` connect failures — genuine
    /// circuit-build timeouts a fresh channel can plausibly fix.
    net_timeout_count: Arc<AtomicU64>,
    /// Monotonic `NoPath`/`NoExit` connect failures — no usable exit path;
    /// not a stale-channel condition.
    no_path_count: Arc<AtomicU64>,
    /// Monotonic post-proxy failures (`PostSocks*`/`PostHttp*`).
    post_proxy_count: Arc<AtomicU64>,
}

impl TorHealth {
    /// Bump the attempt counter. Called on every `TorTunnel::connect`.
    pub fn record_attempt(&self) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// Stamp "now" as the last successful connect. Called only on success.
    pub fn record_success(&self) {
        let mut last = self.success.lock().unwrap_or_else(|e| e.into_inner());
        last.generation = last.generation.wrapping_add(1);
        last.instant = Some(tokio::time::Instant::now());
        self.last_success.store(unix_secs(), Ordering::Relaxed);
    }

    pub(super) fn success_snapshot(&self) -> SuccessSnapshot {
        *self.success.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when the last recorded success is newer than `window`; used to
    /// decide whether Tor still looks responsive.
    pub fn successful_within(&self, window: Duration) -> bool {
        self.success_snapshot()
            .instant
            .is_some_and(|last| last.elapsed() < window)
    }

    /// Compatibility no-op: the last successful target is not retained.
    /// Kept public so callers compile unchanged.
    pub fn record_success_target(&self, _host: &str, _port: u16) {}

    /// Unix-seconds of the last successful connect; 0 until the first
    /// success is recorded. Part of the public status surface.
    pub fn last_success_secs(&self) -> u64 {
        self.last_success.load(Ordering::Relaxed)
    }

    /// Monotonic attempt counter across the handle's lifetime. Part of the
    /// public status surface.
    pub fn attempt_count(&self) -> u64 {
        self.attempts.load(Ordering::Relaxed)
    }

    /// Bump the `RemoteNetworkTimeout` class counter. See
    /// [`classify_and_record`] for where this is called from the hot path.
    pub fn record_remote_timeout(&self) {
        self.remote_timeout_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Bump the `TorAccessFailed` class counter.
    pub fn record_access_failed(&self) {
        self.access_failed_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Bump the `TorNetworkTimeout` class counter.
    pub fn record_net_timeout(&self) {
        self.net_timeout_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Bump the `NoPath`/`NoExit` class counter.
    pub fn record_no_path(&self) {
        self.no_path_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Bump the post-proxy failure counter.
    pub fn record_post_proxy(&self) {
        self.post_proxy_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Cumulative `RemoteNetworkTimeout` count. The watchdog loop is
    /// expected to compare this against the previous tick's value (the same
    /// delta pattern as `attempt_count`) rather than treat it as a
    /// per-interval value — there is no reset method by design.
    ///
    /// Read by `spawn_tor_watchdog`'s loop to feed [`should_decline_rebuild`]
    /// — see that function's doc comment for how the delta is used.
    pub fn remote_timeout_count(&self) -> u64 {
        self.remote_timeout_count.load(Ordering::Relaxed)
    }

    /// Cumulative `TorAccessFailed` count. See `remote_timeout_count` for
    /// the delta-reading convention and its use in the watchdog loop.
    pub fn access_failed_count(&self) -> u64 {
        self.access_failed_count.load(Ordering::Relaxed)
    }

    /// Cumulative `TorNetworkTimeout` count. See `remote_timeout_count` for
    /// the delta-reading convention and its use in the watchdog loop.
    pub fn net_timeout_count(&self) -> u64 {
        self.net_timeout_count.load(Ordering::Relaxed)
    }

    /// Cumulative `NoPath`/`NoExit` count.
    pub fn no_path_count(&self) -> u64 {
        self.no_path_count.load(Ordering::Relaxed)
    }

    /// Cumulative post-proxy failure count.
    pub fn post_proxy_count(&self) -> u64 {
        self.post_proxy_count.load(Ordering::Relaxed)
    }
}

/// Failure classes the watchdog's signature gate distinguishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FailureClass {
    RemoteTimeout,
    AccessFailed,
    NetTimeout,
    NoPath,
}

/// Map a connect error kind to a watchdog failure class, when relevant.
pub(super) fn classify_connect_kind(kind: tor_error::ErrorKind) -> Option<FailureClass> {
    match kind {
        tor_error::ErrorKind::RemoteNetworkTimeout => Some(FailureClass::RemoteTimeout),
        tor_error::ErrorKind::TorAccessFailed => Some(FailureClass::AccessFailed),
        tor_error::ErrorKind::TorNetworkTimeout => Some(FailureClass::NetTimeout),
        tor_error::ErrorKind::NoPath | tor_error::ErrorKind::NoExit => Some(FailureClass::NoPath),
        _ => None,
    }
}

/// Bump the counter matching `class`.
pub(super) fn record_failure_class(class: FailureClass, health: &TorHealth) {
    match class {
        FailureClass::RemoteTimeout => health.record_remote_timeout(),
        FailureClass::AccessFailed => health.record_access_failed(),
        FailureClass::NetTimeout => health.record_net_timeout(),
        FailureClass::NoPath => health.record_no_path(),
    }
}

/// Classify a failed connect/post-proxy error and bump the matching counter
/// on `health`. Other `TorError` variants and unrelated error kinds are left
/// uncounted — the classification is deliberately narrow.
pub fn classify_and_record(err: &arti_wrapper::TorError, health: &TorHealth) {
    match err {
        arti_wrapper::TorError::Connect { source, .. } => {
            if let Some(class) = classify_connect_kind(tor_error::HasKind::kind(source)) {
                record_failure_class(class, health);
            }
        }
        arti_wrapper::TorError::PostSocks(_)
        | arti_wrapper::TorError::PostSocksTimeout
        | arti_wrapper::TorError::PostHttp(_)
        | arti_wrapper::TorError::PostHttpTimeout => health.record_post_proxy(),
        _ => {}
    }
}

/// Swappable handle to the live `TorTunnel`, shared between the accept
/// loop (reads the current tunnel for each new connection), the watchdog
/// (replaces it after a rebuild) and the bridge-maintenance loop (reads it
/// for over-Tor candidate-pool refreshes). All clones share one slot, so a
/// terminate-and-reconnect becomes visible to every consumer without
/// re-distribution — even though the watchdog no longer replaces the
/// tunnel value itself, the slot indirection is still what lets the accept
/// loop and the bridge-maintenance loop read "the current tunnel" without
/// each holding a fixed clone.
#[derive(Clone)]
pub struct TorHandle {
    /// `Option` so the slot can be drained at shutdown, dropping the last
    /// in-slot reference and letting arti's reactor close the PT children
    /// and release the state-dir lock.
    slot: Arc<RwLock<Option<TorTunnel>>>,
    health: TorHealth,
    active_bridges: Arc<Mutex<ActiveBridges>>,
    refresh: Arc<BridgeRefresh>,
    /// The arti state dir the running client uses (the value
    /// `Settings::state_dir` set by `tor_setup::arti_base_dir`).
    pub(crate) state_dir: Option<std::sync::Arc<std::path::Path>>,
}

#[derive(Default)]
struct ActiveBridges {
    bridges: Vec<BridgeLine>,
    activated: Option<tokio::time::Instant>,
}

impl ActiveBridges {
    fn update(&mut self, bridges: Vec<BridgeLine>) {
        if self.bridges != bridges {
            self.bridges = bridges;
            self.activated = Some(tokio::time::Instant::now());
        }
    }

    fn settling(&self, last_success: Option<tokio::time::Instant>) -> bool {
        self.activated.is_some_and(|activated| {
            !self.bridges.is_empty()
                && activated.elapsed() < Duration::from_secs(45)
                && last_success.is_none_or(|success| success < activated)
        })
    }
}

/// Cross-task signaling for bridge refresh: the bridge-maintenance loop
/// sets `needed` and waits on `notified`; connection paths request recovery
/// through `request`/`request_after_failure` and tick `recovery` while a
/// long connection attempt is in flight.
#[derive(Debug, Default)]
pub struct BridgeRefresh {
    needed: AtomicBool,
    notify: Notify,
    recovery: Arc<Notify>,
}

impl BridgeRefresh {
    /// Mark whether a bridge refresh is currently needed.
    pub fn set_needed(&self, needed: bool) {
        self.needed.store(needed, Ordering::Relaxed);
    }

    /// Whether a bridge refresh is currently marked as needed.
    pub fn is_needed(&self) -> bool {
        self.needed.load(Ordering::Relaxed)
    }

    /// Wake the refresh waiter if a refresh is currently needed.
    pub fn request(&self) {
        if self.needed.load(Ordering::Relaxed) {
            self.notify.notify_one();
        }
    }

    /// Wait until a refresh has been requested (cancel-safe: the permit
    /// is returned on drop).
    pub async fn notified(&self) {
        self.notify.notified().await;
    }

    /// The notify used to signal in-flight recovery attempts.
    pub fn recovery(&self) -> &Arc<Notify> {
        &self.recovery
    }

    /// Request recovery while keeping the same connection attempt alive.
    /// cancel-safe: NO — dropping this wrapper also drops the owned attempt.
    /// Poll `recovery` periodically while `connection` runs, so a stalled
    /// attempt can trigger bridge refresh mid-flight.
    pub async fn track_connection<F: std::future::Future>(&self, connection: F) -> F::Output {
        tokio::pin!(connection);
        let period = Duration::from_secs(15);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                result = connection.as_mut() => return result,
                _ = ticker.tick() => self.recovery.notify_one(),
            }
        }
    }

    /// Request recovery after a connect failure whose error kind is one
    /// the bridge refresh can plausibly fix; other errors are ignored.
    pub fn request_after_failure(&self, error: &arti_wrapper::TorError) {
        let arti_wrapper::TorError::Connect { source, .. } = error else {
            return;
        };
        if matches!(
            tor_error::HasKind::kind(source),
            tor_error::ErrorKind::TorAccessFailed
                | tor_error::ErrorKind::TorNetworkTimeout
                | tor_error::ErrorKind::TorProtocolViolation
        ) {
            self.recovery.notify_one();
        }
    }
}

impl TorHandle {
    /// Wrap the bootstrapped tunnel. The handle is cheap to clone.
    ///
    /// Production producers should use [`new_with_settings`]; a handle built
    /// here tracks no active bridges, so bridge producers
    /// (verifier/warmer/failover) see an empty set.
    pub fn new(tor: TorTunnel) -> Self {
        Self {
            slot: Arc::new(RwLock::new(Some(tor))),
            health: TorHealth::default(),
            active_bridges: Arc::new(Mutex::new(ActiveBridges::default())),
            refresh: Arc::new(BridgeRefresh::default()),
            state_dir: None,
        }
    }

    /// Wrap the bootstrapped tunnel and initialize its tracked bridge set and
    /// state dir from the settings the client was built with.
    pub fn new_with_settings(tor: TorTunnel, settings: &arti_wrapper::Settings) -> Self {
        let mut handle = Self::new(tor);
        handle.set_active_bridges(settings.bridges.clone());
        handle.state_dir = settings.state_dir.as_deref().map(std::sync::Arc::from);
        handle
    }

    /// The arti state dir the running client uses, when known.
    pub fn state_dir(&self) -> Option<&std::path::Path> {
        self.state_dir.as_deref()
    }

    /// Nonblocking probe of Arti readiness and progress. A retained reader
    /// never owns the tunnel; a busy or drained slot has no sample.
    pub fn bootstrap_reader(&self) -> impl Fn() -> Option<(bool, f32)> + Send + Sync + use<> {
        let slot = Arc::downgrade(&self.slot);
        move || {
            let slot = slot.upgrade()?;
            let guard = slot.try_read().ok()?;
            let status = guard.as_ref()?.raw().bootstrap_status();
            Some((status.ready_for_traffic(), status.as_frac()))
        }
    }

    /// Snapshot the current tunnel for a new connection. Returns `None`
    /// only while the server is shutting down (the slot has been drained);
    /// callers should treat that as a transient "unavailable" error. A
    /// `TorTunnel` is an `Arc<TorClient>` internally, so the clone is cheap.
    pub async fn tunnel(&self) -> Option<TorTunnel> {
        self.slot.read().await.clone()
    }

    // Fail closed if a slot writer is active; never wait after validation.
    pub(super) fn still_current(&self, checked: &TorTunnel) -> bool {
        self.slot.try_read().is_ok_and(|slot| {
            slot.as_ref()
                .is_some_and(|tor| std::ptr::eq(tor.raw(), checked.raw()))
        })
    }

    /// Circuit-level health counters shared with the watchdog.
    pub fn health(&self) -> &TorHealth {
        &self.health
    }

    /// The bridge lines currently active in the underlying client config.
    pub fn active_bridges(&self) -> Vec<BridgeLine> {
        self.active_bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bridges
            .clone()
    }

    /// Replace the tracked active bridge set (records activation time so
    /// `route_is_settling` can judge freshness).
    pub fn set_active_bridges(&self, bridges: Vec<BridgeLine>) {
        self.active_bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .update(bridges);
    }

    /// Give an authenticated channel time to fetch its descriptor and build a circuit.
    /// True while the route was recently (re)activated and has not yet
    /// seen its first successful connect — callers should wait instead of
    /// treating the route as broken.
    pub fn route_is_settling(&self) -> bool {
        let last_success = self.health.success_snapshot().instant;
        self.active_bridges
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settling(last_success)
    }

    /// Access the shared [`BridgeRefresh`] signaling state.
    pub fn bridge_refresh(&self) -> &BridgeRefresh {
        &self.refresh
    }

    /// Take the tunnel out of the slot (graceful shutdown). The returned
    /// `TorTunnel`, when dropped, releases the slot's reference; the
    /// reactor/PT teardown follows once the remaining in-flight clones drain.
    pub async fn drain(self) -> Option<TorTunnel> {
        self.slot.write().await.take()
    }
}

#[cfg(test)]
mod sdk14_tests {
    use super::*;
    use std::sync::Once;

    #[tokio::test(start_paused = true)]
    async fn unix_clock_jumps_do_not_change_success_age() {
        use super::super::readiness::success_age;
        let started = tokio::time::Instant::now();
        let health = TorHealth::default();
        tokio::time::advance(Duration::from_secs(10)).await;
        health.record_success();
        for (wall, elapsed) in [(u64::MAX, 1), (1, 2)] {
            health.last_success.store(wall, Ordering::Relaxed);
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(health.last_success_secs(), wall);
            assert_eq!(
                success_age(started, health.success_snapshot().instant).as_secs(),
                elapsed
            );
        }
    }

    #[tokio::test]
    async fn new_leaves_active_bridges_empty_while_new_with_settings_seeds_them() {
        static CRYPTO_PROVIDER: Once = Once::new();
        CRYPTO_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        let dir = tempfile::tempdir().unwrap();
        let bridge: BridgeLine = "192.0.2.14:443 1414141414141414141414141414141414141414"
            .parse()
            .unwrap();
        let settings = arti_wrapper::Settings {
            state_dir: Some(dir.path().to_path_buf()),
            bridges: vec![bridge.clone()],
            ..Default::default()
        };
        let tunnel = TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();

        let handle = TorHandle::new(tunnel.clone());
        assert!(handle.active_bridges().is_empty());
        let read = handle.bootstrap_reader();
        let expected = tunnel.raw().bootstrap_status();
        assert_eq!(
            read(),
            Some((expected.ready_for_traffic(), expected.as_frac()))
        );
        let guard = handle.slot.write().await;
        assert_eq!(read(), None);
        drop(guard);
        drop(handle);
        assert_eq!(read(), None);
        assert_eq!(
            TorHandle::new_with_settings(tunnel, &settings).active_bridges(),
            vec![bridge]
        );
    }

    #[tokio::test]
    async fn cloning_handle_shares_state_dir_allocation_and_preserves_path() {
        static CRYPTO_PROVIDER: Once = Once::new();
        CRYPTO_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        let dir = tempfile::tempdir().unwrap();
        let settings = arti_wrapper::Settings {
            state_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let tunnel = TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();
        let handle = TorHandle::new_with_settings(tunnel, &settings);
        let cloned = handle.clone();

        assert_eq!(handle.state_dir(), Some(dir.path()));
        assert_eq!(cloned.state_dir(), Some(dir.path()));
        let original = handle.state_dir.as_ref().expect("state dir stored");
        let shared = cloned.state_dir.as_ref().expect("state dir cloned");
        assert!(
            std::sync::Arc::ptr_eq(original, shared),
            "cloning TorHandle must share the state_dir allocation"
        );
        assert_eq!(std::sync::Arc::strong_count(original), 2);
    }

    #[tokio::test]
    async fn sdk14_new_with_settings_initializes_active_bridges_and_verifier_candidates() {
        static CRYPTO_PROVIDER: Once = Once::new();
        CRYPTO_PROVIDER.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        let dir = tempfile::tempdir().unwrap();
        let bridge: BridgeLine = "192.0.2.14:443 1414141414141414141414141414141414141414"
            .parse()
            .unwrap();
        let inactive: BridgeLine = "192.0.2.15:443 1515151515151515151515151515151515151515"
            .parse()
            .unwrap();
        let settings = arti_wrapper::Settings {
            state_dir: Some(dir.path().to_path_buf()),
            bridges: vec![bridge.clone()],
            ..Default::default()
        };
        let tunnel = TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();
        let handle = TorHandle::new_with_settings(tunnel, &settings);

        assert_eq!(handle.active_bridges(), vec![bridge.clone()]);
        assert!(handle.route_is_settling());

        let store_path = dir.path().join("bridge-health.log");
        let mut store = bridge_store::BridgeStore::load(store_path.clone()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let bridges = [bridge.clone(), inactive];
        let alive = bridges
            .iter()
            .cloned()
            .map(|bridge| (bridge, Duration::from_millis(5)))
            .collect::<Vec<_>>();
        assert!(store
            .note_probe_round(&bridges, &alive, now, Duration::from_secs(60), 5, 5,)
            .is_empty());
        for (bridge, _) in &alive {
            store.note_channel_success_at(bridge, now);
        }
        store.save().unwrap();

        let saved = bridge_store::BridgeStore::load(store_path).unwrap();
        let active = handle.active_bridges();
        let candidates = saved.needing_circuit_verification(
            now,
            Duration::from_secs(24 * 60 * 60),
            2,
            |candidate| active.contains(candidate),
        );
        assert_eq!(candidates, vec![bridge]);
    }
}

#[cfg(test)]
mod activation_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn repeated_selection_does_not_extend_bootstrap_grace() {
        let bridge: BridgeLine =
            "obfs4 192.0.2.1:443 1111111111111111111111111111111111111111 cert=AAA"
                .parse()
                .unwrap();
        let mut active = ActiveBridges::default();
        assert!(!active.settling(None));
        let old_success = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        active.update(vec![bridge.clone()]);
        assert!(active.settling(Some(old_success)));
        tokio::time::advance(Duration::from_secs(15)).await;
        active.update(vec![bridge.clone()]);
        assert!(active.settling(None));
        tokio::time::advance(Duration::from_secs(30)).await;
        assert!(!active.settling(None));
        active.update(Vec::new());
        assert!(!active.settling(None));
        active.update(vec![bridge]);
        assert!(active.settling(None));
        assert!(!active.settling(Some(tokio::time::Instant::now())));
    }
}
