//! Thin wrapper over `arti-client`: bootstraps a Tor client and opens streams
//! through the Tor network. The returned `DataStream` implements
//! `futures::AsyncRead/Write` — wrap it with `tokio_util::compat` when a tokio
//! interface is needed.
//!
//! Supports configuring bridges (with pluggable transports) via [`Settings`].
#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use arti_client::config::pt::TransportConfigBuilder;
/// Конструктор цели моста для доступа к менеджеру каналов Arti.
pub use arti_client::config::BridgeConfigBuilder;
use arti_client::config::{CfgPath, Reconfigure, TorClientConfigBuilder};
/// Поток данных, открытый через Tor.
pub use arti_client::DataStream;
use arti_client::{BootstrapBehavior, CountryCode, TorClient, TorClientConfig};
use bridge_line::BridgeLine;
/// Назначение канала при запросе к менеджеру Arti.
pub use tor_chanmgr::ChannelUsage;
use tor_linkspec::HasChanMethod;
use tor_rtcompat::PreferredRuntime;

#[path = "proxy/error.rs"]
mod error;
pub use error::TorError;

/// Re-exported so callers (e.g. `apps/socks5-proxy/src/tor_watchdog.rs`) do
/// not need a direct dependency on `tor-guardmgr` just to call
/// [`TorTunnel::signal_bridge_failure`]. Mirrors `arti_client`'s own
/// re-export of the same type from its crate root.
pub use tor_guardmgr::ExternalActivity;

/// Crate-wide result alias with [`TorError`] as the error type.
pub type Result<T, E = TorError> = std::result::Result<T, E>;

/// A bootstrap-progress event, flattened from arti's `BootstrapStatus`
/// for embedders (CLI logging, the future JNI FFI crate). Treat
/// `Progress` values as idempotent state updates, not a counter: arti's
/// underlying watch stream coalesces and may repeat values.
#[derive(Debug, Clone, PartialEq)]
pub enum BootstrapEvent {
    /// Rough progress estimate (`0.0..=1.0`, arti's `as_frac()`) plus arti's own
    /// human-readable phase description (`BootstrapStatus`'s `Display` impl, e.g.
    /// "15%: connecting successfully; directory is fetching a consensus") -- the exact text
    /// already visible in this crate's own tracing logs, now also handed to embedders instead
    /// of being dropped at this boundary.
    Progress(f32, String),
    /// The client is ready to carry traffic (`ready_for_traffic()`).
    Ready,
    /// arti currently reports it cannot make forward progress
    /// (a human-readable blockage reason). Not necessarily fatal —
    /// bootstrap status is non-monotonic.
    Blocked(String),
    /// The bootstrap attempt failed (the `wait_bootstrapped` error,
    /// with its cause chain rendered into the string).
    Failed(String),
}

/// Callback invoked for every [`BootstrapEvent`]. Shared via `Arc` (not
/// `Box`) so the same callback can be held by both the event-forwarding
/// task and the code awaiting bootstrap completion.
pub type BootstrapEventCallback = Arc<dyn Fn(BootstrapEvent) + Send + Sync>;

/// Bootstrap-time settings for [`TorTunnel`].
#[derive(Debug, Clone)]
pub struct Settings {
    /// Optional SOCKS5 pre-transport endpoint for owner-level routing. Credentials are redacted in Debug output.
    pub pre_endpoint: Option<Socks5PreEndpoint>,
    /// Route the bundled PT (desktop: this binary; Android: the shipped
    /// `pt-helper` in the app's native library directory) through the
    /// owner's SOCKS5 pre route.
    pub stock_pt_proxy: bool,
    /// Bridges to use. When non-empty, the client will go through these
    /// instead of public guards.
    pub bridges: Vec<BridgeLine>,
    /// Path to a pluggable-transport binary (e.g. `lyrebird`/`obfs4proxy`).
    /// Required if any bridge specifies a transport other than `none`.
    pub pt_binary: Option<PathBuf>,
    /// Additional protocols supported by `pt_binary`, for probing inactive transports.
    pub extra_pt_protocols: Vec<String>,
    /// Base directory for arti's on-disk **state** and **cache**. When set,
    /// arti's `state_dir`/`cache_dir` are pinned under here (`state/` and
    /// `cache/` subdirs) instead of arti's per-user OS-default location.
    ///
    /// Pinning this matters: the OS-default arti dirs are **shared across
    /// every arti instance on the machine** and persist across runs, so a
    /// stale guard sample / cached consensus from a previous (or unrelated)
    /// run can shadow the bridges we configure here. An app-local dir makes
    /// state predictable and wipeable. `None` keeps arti's default.
    pub state_dir: Option<PathBuf>,
    /// Override just the **cache** location, independent of `state_dir`. Only meaningful
    /// when `state_dir` is also set (state_dir's own `cache/` subdir is the default cache
    /// location otherwise). `None` keeps the `state_dir`-derived default.
    ///
    /// Exists for [`TorTunnel::verify_bridge_reachable`]: consensus/microdescriptor data is
    /// public and bridge-independent, so a one-off throwaway client checking a single
    /// candidate bridge can safely share an already-bootstrapped client's cache (turning a
    /// from-scratch multi-minute directory fetch into a near-instant hit) while still using
    /// its own, unshared `state_dir` for guard state -- an unverified candidate must never
    /// become part of anyone's real guard sample.
    pub cache_dir: Option<PathBuf>,
    /// Tier 2 (docs/plans/circuit-speed-plan.md): restrict middle/exit relay selection to the
    /// upper `min_bandwidth_percentile`-th percentile of consensus bandwidth. `0` (default)
    /// disables the floor -- stock, bandwidth-weighted-but-unrestricted selection. Trades
    /// anonymity (a smaller candidate pool) for fewer slow hops.
    pub min_bandwidth_percentile: u8,
    /// Number of relays in the client onion-service circuits (rendezvous, introduction, HsDir). Defaults to `3`; only `2` and `3` are valid. Ordinary exit circuits always use three.
    pub circuit_hops: u8,
    /// Number of relays in the server-side (published onion service) circuits, including the
    /// appended target relay. Defaults to `4`; only `2..=4` are valid. Ignored under
    /// Lite/Full vanguard modes.
    pub service_circuit_hops: u8,
    /// How many primary guards (bridges) the client's circuits spread over,
    /// via the `guard-n-primary-guards-to-use` net-param override. Defaults
    /// to `1` — stock arti behavior, every circuit through the first guard.
    /// `2` or `3` trade guard stickiness for load spreading and failure
    /// isolation: more bridges see this client's traffic.
    pub guard_spread: u8,
    /// Override the `iat-mode` parameter on every obfs4 bridge line before
    /// handing it to arti. `iat-mode` is a *client-side* obfs4 knob: `0`
    /// sends cells as they come (fastest, but leaves obfs4's packet-size and
    /// timing distribution intact for a statistical/ML classifier to
    /// fingerprint), `1` splits and delays writes, `2` is the paranoid
    /// variant. Nearly every published bridge line ships `iat-mode=0`, so
    /// enabling the randomiser has to happen here rather than by picking
    /// different bridges. `None` (default) keeps whatever each line
    /// published. Costs latency and throughput -- only worth it where DPI
    /// actively kills obfs4 streams.
    pub obfs4_iat_mode: Option<u8>,
    /// Disables preemptive circuit-building (`false` keeps arti's normal
    /// "keep a couple of circuits warm for common ports" behavior).
    ///
    /// Exists for [`TorTunnel::verify_bridge_reachable`]'s single-bridge,
    /// single-purpose client: with exactly one guard in the whole sample,
    /// arti's preemptive builder, its timeout-calibration builder, and our
    /// own explicit connect all try to open a channel to that *one* bridge
    /// at once. A real obfs4 bridge's flood/abuse protection can reset a
    /// burst of simultaneous connections like that (the same failure mode
    /// `build_config`'s download-schedule comment above already documents
    /// for consensus-fetch parallelism) -- and even when it doesn't, it is
    /// pure waste for a client that will be torn down after one probe.
    pub disable_preemptive_circuits: bool,
    /// Optional first-attempt timeout for exit CONNECT stream opens. When set,
    /// the one retry keeps arti's ordinary `connect_timeout` budget.
    pub initial_connect_timeout: Option<Duration>,
    /// Two-letter code of the country whose exits carry the streams of
    /// [`TorTunnel::connect_isolated`]. Strict: with no usable exit there the
    /// stream fails, it never leaves from another country. Onion services have
    /// no exit and ignore it. `None` (default) lets arti pick any exit.
    pub exit_country: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            bridges: Vec::new(),
            pre_endpoint: None,
            stock_pt_proxy: false,
            pt_binary: None,
            extra_pt_protocols: Vec::new(),
            state_dir: None,
            cache_dir: None,
            min_bandwidth_percentile: 0,
            circuit_hops: 3,
            service_circuit_hops: 4,
            guard_spread: 1,
            obfs4_iat_mode: None,
            disable_preemptive_circuits: false,
            initial_connect_timeout: None,
            exit_country: None,
        }
    }
}

impl Settings {
    /// Whether every behavioural field equals [`Settings::default`]: no
    /// bridges, no pluggable transport, no obfs4 override, stock circuit
    /// building and stream timeouts. `state_dir`/`cache_dir` are location
    /// hints rather than behaviour, so they are deliberately not compared —
    /// a client with only those set still behaves like the default one.
    pub fn is_default(&self) -> bool {
        self.pre_endpoint.is_none()
            && !self.stock_pt_proxy
            && self.bridges.is_empty()
            && self.pt_binary.is_none()
            && self.extra_pt_protocols.is_empty()
            && self.min_bandwidth_percentile == 0
            && self.circuit_hops == 3
            && self.service_circuit_hops == 4
            && self.guard_spread == 1
            && self.obfs4_iat_mode.is_none()
            && !self.disable_preemptive_circuits
            && self.initial_connect_timeout.is_none()
            && self.exit_country.is_none()
    }
}

/// Apply [`Settings::obfs4_iat_mode`] to one bridge line.
///
/// Only obfs4 carries `iat-mode`; other transports (webtunnel, plain) are
/// returned untouched, as is every line when no override is configured.
fn with_iat_mode_override(line: &BridgeLine, iat_mode: Option<u8>) -> BridgeLine {
    let Some(mode) = iat_mode else {
        return line.clone();
    };
    if line.transport.as_deref() != Some("obfs4") {
        return line.clone();
    }
    let mut overridden = line.clone();
    overridden
        .params
        .insert("iat-mode".to_owned(), mode.to_string());
    overridden
}

/// Parse a bridge line for arti, applying the same client-side obfs4 setting
/// override as [`build_config`].
fn build_bridge_config_builder(
    line: &BridgeLine,
    iat_mode: Option<u8>,
) -> Result<(String, BridgeConfigBuilder)> {
    let serialized = with_iat_mode_override(line, iat_mode).to_string();
    let builder: BridgeConfigBuilder =
        serialized
            .parse()
            .map_err(|e: arti_client::config::BridgeParseError| {
                TorError::InvalidBridge(format!("{serialized:?}: {e}"))
            })?;
    Ok((serialized, builder))
}

fn build_bridge_target(
    line: &BridgeLine,
    iat_mode: Option<u8>,
) -> Result<(String, tor_guardmgr::bridge::BridgeConfig)> {
    let (serialized, builder) = build_bridge_config_builder(line, iat_mode)?;
    let target = builder
        .build()
        .map_err(|e| TorError::InvalidBridge(format!("{serialized:?}: {e}")))?;
    Ok((serialized, target))
}

/// Tor tunnel client. Cheap to clone (uses `Arc` internally).
#[derive(Clone)]
pub struct TorTunnel {
    inner: Arc<TorClient<PreferredRuntime>>,
    obfs4_iat_mode: Arc<RwLock<Option<u8>>>,
    pre_endpoint: Option<Option<Socks5PreEndpoint>>,
    exit_country: Option<CountryCode>,
}

mod bootstrap_event;
mod isolation;
use bootstrap_event::emit_bootstrap_event;
use isolation::stream_prefs;
pub use isolation::{AccountIsolation, StreamRoute};

/// Render an error plus its whole `source()` chain into one line
/// ("msg: cause: cause") — thiserror's `Display` stops at the top layer,
/// and the FFI consumer only gets the string.
fn error_chain_string(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(err) = source {
        text.push_str(": ");
        text.push_str(&err.to_string());
        source = err.source();
    }
    text
}

impl TorTunnel {
    /// Bootstrap a Tor client with default configuration.
    pub async fn bootstrap() -> Result<Self> {
        Self::bootstrap_with(Settings::default()).await
    }

    /// Bootstrap a Tor client applying the given [`Settings`].
    pub async fn bootstrap_with(settings: Settings) -> Result<Self> {
        pre_endpoint::reject_one_shot_pre_pt(&settings)?;
        let pre = settings.pre_endpoint.clone();
        let iat_mode = settings.obfs4_iat_mode;
        let config = build_config(&settings)?;
        let mut tunnel = Self::bootstrap_raw_with_mode(config, iat_mode).await?;
        tunnel.pre_endpoint = Some(pre);
        tunnel.exit_country = parse_exit_country(settings.exit_country.as_deref())?;
        Ok(tunnel)
    }
    /// Bootstrap using a pre-built `arti-client` config (escape hatch).
    pub async fn bootstrap_raw(config: TorClientConfig) -> Result<Self> {
        Self::bootstrap_raw_with_mode(pre_endpoint::checked_raw(config)?, None).await
    }

    async fn bootstrap_raw_with_mode(
        config: TorClientConfig,
        obfs4_iat_mode: Option<u8>,
    ) -> Result<Self> {
        tracing::info!("bootstrapping Tor client...");
        let client = tor_builder(config)?
            .create_bootstrapped()
            .await
            .map_err(TorError::Bootstrap)?;
        tracing::info!("Tor is ready");
        Ok(Self {
            inner: client,
            obfs4_iat_mode: Arc::new(RwLock::new(obfs4_iat_mode)),
            pre_endpoint: None,
            exit_country: None,
        })
    }
    /// Forward this client's bootstrap events to `on_event`. The current status
    /// is emitted synchronously first: `Ready` alone if the client can already
    /// carry traffic, otherwise `Progress` (+ `Blocked` when arti reports a
    /// blockage). A background Tokio task then emits the same per observed
    /// status change and a final `Ready`, after which it exits. This is a
    /// *bootstrap* channel, not an ongoing health monitor: post-ready status
    /// changes (e.g. losing the network later) are not delivered; use the
    /// watchdog for that.
    ///
    /// The initial callbacks run on the caller's thread. If the client is
    /// already ready, no task is spawned; otherwise subsequent callbacks run
    /// on the forwarding Tokio task. The task holds the event stream and
    /// callback, not a client clone.
    ///
    /// # Panics
    ///
    /// Panics if the forwarding task needs to be spawned but no Tokio runtime
    /// is currently entered when this method is called. The synchronous
    /// callback may also panic itself;
    /// neither is caught or recovered here.
    pub fn forward_bootstrap_events(&self, on_event: BootstrapEventCallback) {
        use futures::StreamExt as _;
        let mut events = self.inner.bootstrap_events();
        if emit_bootstrap_event(&self.inner.bootstrap_status(), &on_event) {
            return;
        }
        tokio::spawn(async move {
            while let Some(status) = events.next().await {
                if emit_bootstrap_event(&status, &on_event) {
                    return;
                }
            }
        });
    }

    /// [`bootstrap_with`](Self::bootstrap_with) plus an optional
    /// bootstrap-event subscription — the entry point the future JNI FFI
    /// crate will use. Uses the timeout-safe two-step path
    /// ([`create_unbootstrapped`](Self::create_unbootstrapped) →
    /// [`wait_bootstrapped`](Self::wait_bootstrapped)) rather than the
    /// one-shot `create_bootstrapped`, so see the former's docs for why the
    /// `TorTunnel` stays owned by the caller on a failed/cancelled wait.
    /// `None` behaves like `bootstrap_with` minus the event forwarding.
    /// On bootstrap failure the callback receives
    /// [`BootstrapEvent::Failed`] (error + cause chain) and the error is
    /// still returned.
    pub async fn bootstrap_with_notify(
        settings: Settings,
        on_event: Option<BootstrapEventCallback>,
    ) -> Result<Self> {
        pre_endpoint::reject_one_shot_pre_pt(&settings)?;
        let iat_mode = settings.obfs4_iat_mode;
        let config = build_config(&settings)?;
        let mut tunnel = Self::create_unbootstrapped_with_mode(config, iat_mode)?;
        tunnel.pre_endpoint = Some(settings.pre_endpoint.clone());
        tunnel.exit_country = parse_exit_country(settings.exit_country.as_deref())?;
        if let Some(on_event) = &on_event {
            tunnel.forward_bootstrap_events(on_event.clone());
        }
        match tunnel.wait_bootstrapped().await {
            Ok(()) => Ok(tunnel),
            Err(error) => {
                if let Some(on_event) = &on_event {
                    on_event(BootstrapEvent::Failed(error_chain_string(&error)));
                }
                Err(error)
            }
        }
    }

    /// Open a stream from an exit in any country, for the program's own checks;
    /// client traffic uses [`connect_isolated`](Self::connect_isolated).
    /// `host` may be a domain (including `.onion`) or an IP address.
    pub async fn connect(&self, host: &str, port: u16) -> Result<DataStream> {
        self.inner
            .connect((host, port))
            .await
            .map_err(|source| TorError::Connect {
                host: host.to_string(),
                port,
                source,
            })
    }

    /// Open a stream for client traffic: from the exit country of the
    /// settings, with optional per-account stream isolation.
    ///
    /// `Some(iso)` pins the stream to `iso`'s isolation group, so streams of
    /// one authenticated account share circuits only with each other; `None`
    /// keeps the stock shared-circuit behavior used by anonymous traffic.
    pub async fn connect_isolated(
        &self,
        host: &str,
        port: u16,
        iso: Option<&AccountIsolation>,
    ) -> Result<DataStream> {
        let prefs = stream_prefs(iso, self.exit_country);
        self.inner
            .connect_with_prefs((host, port), &prefs)
            .await
            .map_err(|source| TorError::Connect {
                host: host.to_string(),
                port,
                source,
            })
    }

    /// Access the inner `TorClient` for features not exposed by the wrapper.
    pub fn raw(&self) -> &TorClient<PreferredRuntime> {
        &self.inner
    }

    /// Unconditionally close every channel this client's `ChanMgr` currently
    /// tracks, in place, without constructing a new `TorClient`.
    ///
    /// Requires the vendored `tor-chanmgr` patch (see
    /// `vendor/tor-chanmgr/src/lib.rs`'s `ChanMgr::terminate_all_channels`)
    /// and `arti-client`'s `experimental-api` feature, which is what gates
    /// `TorClient::chanmgr()`. Any circuit builder holding a reference to a
    /// terminated channel observes it fail exactly as it would after a real
    /// network-level disconnection; `ChanMgr::get_or_launch` transparently
    /// builds a fresh channel (over the same already-warm guard/bridge-
    /// descriptor state) the next time one is requested. See
    /// `tor_watchdog.rs`'s module doc comment for why this replaced building
    /// a whole second `TorClient` in a cold rebuild-slot directory.
    ///
    /// `TorClient::chanmgr()` itself returns a `Result` — it fails only when
    /// the client is not in a "running" state (e.g. fully dormant); that
    /// failure is surfaced here rather than swallowed so the watchdog can
    /// tell "termination requested, arti will reconnect" from "could not
    /// even reach the channel manager".
    pub fn terminate_all_channels(&self) -> Result<()> {
        let chanmgr = self.inner.chanmgr().map_err(TorError::ChanMgrUnavailable)?;
        chanmgr.terminate_all_channels();
        tracing::debug!(target: "arti_wrapper::channel_reset", "channel termination triggered");
        Ok(())
    }

    /// Open (or reuse) a channel to `bridge`, without building a circuit or
    /// carrying any traffic over it yet.
    ///
    /// This is the primitive behind the background bridge-warming pool
    /// (`bridge_warmer.rs` in `apps/socks5-proxy`): calling
    /// `ChanMgr::get_or_launch` for a bridge populates `tor-chanmgr`'s own
    /// identity-keyed channel cache (see `vendor/tor-chanmgr/src/mgr/
    /// state.rs`), so when arti's guard manager later wants to build a
    /// circuit through the same bridge it transparently reuses the
    /// already-open (and already-warm) channel instead of paying for a
    /// fresh obfs4/webtunnel handshake on the hot path. The routing to a
    /// bridge's pluggable transport (if any) happens automatically inside
    /// `ChanMgr` (`vendor/tor-chanmgr/src/factory.rs`'s `CompoundFactory`)
    /// — callers do not need to special-case PT bridges.
    ///
    /// `usage: ChannelUsage::UserTraffic` is deliberate — it matches what a
    /// real circuit build for user traffic would request, so the resulting
    /// channel is not treated as disposable by any usage-based bookkeeping
    /// `ChanMgr` may apply.
    ///
    /// Return value: `Ok(true)` means the returned channel actually reaches
    /// `bridge`'s endpoint (freshly launched for it, or an already-open
    /// channel whose handshake used the same transport/address), so a
    /// successful warm-up is proof of this bridge line. `Ok(false)` means
    /// `get_or_launch` reused a channel opened through a *different* carrier
    /// (same relay identities, different endpoint — `ChanMgr` selects open
    /// channels by relay identities only, see
    /// `vendor/tor-chanmgr/src/mgr/select.rs`); that is not evidence about
    /// this bridge's own configuration, so callers must not record a
    /// channel-level success, but the check itself did not fail.
    ///
    /// Requires `TorClient::chanmgr()` (the `experimental-api` feature,
    /// already enabled workspace-wide), same as
    /// [`terminate_all_channels`](Self::terminate_all_channels).
    pub async fn warm_bridge(&self, bridge: &BridgeLine) -> Result<bool> {
        let chanmgr = self.inner.chanmgr().map_err(TorError::ChanMgrUnavailable)?;
        let (serialized, target) = build_bridge_target(bridge, self.iat_mode())?;
        let (chan, _provenance) = chanmgr
            .get_or_launch(&target, tor_chanmgr::ChannelUsage::UserTraffic)
            .await
            .map_err(|source| TorError::Warm {
                bridge: serialized,
                source: Box::new(source),
            })?;
        // `Channel::target()` is the actual handshake peer, so this is the
        // only reliable carrier check: the `check_match` inside
        // `get_or_launch` compares relay identities, which different bridge
        // lines (e.g. two webtunnel endpoints of one relay) can share.
        Ok(pre_endpoint::channel_proves_endpoint(
            &chan.target().chan_method(),
            &target.chan_method(),
        ))
    }

    /// Query guard security policy without changing its failure history.
    pub fn bridge_is_disabled(&self, bridge: &BridgeLine) -> Result<bool> {
        let (_serialized, target) = build_bridge_target(bridge, self.iat_mode())?;
        self.inner
            .guard_is_disabled(&target)
            .map_err(TorError::ChanMgrUnavailable)
    }

    /// Tell arti's guard manager that `bridge` has been observed (by this
    /// application, outside of arti's own circuit-build accounting) to be
    /// degrading, so it can factor that into its own primary/confirmed/
    /// sample guard-state machine (prop271) the next time it picks a guard.
    ///
    /// This is the soft-failover primitive behind the stale-channel
    /// watchdog's bridge-degradation check (`tor_watchdog.rs` in
    /// `apps/socks5-proxy`): unlike
    /// [`terminate_all_channels`](Self::terminate_all_channels), which
    /// forces a reconnect over the same guards, this actively nudges arti
    /// away from a specific degrading bridge toward a healthier one, without
    /// this crate having to pick or configure the replacement itself — arti
    /// already owns that decision.
    ///
    /// Symmetric with [`warm_bridge`](Self::warm_bridge): the same
    /// `BridgeLine` → `BridgeConfigBuilder` → `BridgeConfig` conversion is
    /// reused here to obtain a `HasRelayIds` identity, since `BridgeLine`
    /// itself does not implement that trait.
    ///
    /// Requires `TorClient::note_external_guard_failure` (the
    /// `experimental-api` feature, already enabled workspace-wide) — see
    /// `vendor/arti-client/src/client.rs`. That call only fails when the
    /// client is not in a "running" state (e.g. fully dormant or not yet
    /// bootstrapped); that failure is surfaced here rather than swallowed,
    /// mirroring [`terminate_all_channels`](Self::terminate_all_channels)'s
    /// and [`warm_bridge`](Self::warm_bridge)'s error handling.
    pub fn signal_bridge_failure(
        &self,
        bridge: &BridgeLine,
        activity: tor_guardmgr::ExternalActivity,
    ) -> Result<()> {
        let (serialized, target) = build_bridge_target(bridge, self.iat_mode())?;
        self.inner
            .note_external_guard_failure(&target, activity)
            .map_err(|source| TorError::SignalFailure {
                bridge: serialized,
                source,
            })
    }

    /// Construct a `TorClient` without waiting for network bootstrap.
    ///
    /// Requires the caller to already be inside an entered Tokio runtime:
    /// construction looks up the current runtime, and running outside one
    /// returns `TorError::BuildConfig` (it does not panic).
    /// Synchronous — no `.await` inside, so nothing external can cancel it
    /// mid-construction; it either returns a fully owned client or an error,
    /// atomically. Pair with [`wait_bootstrapped`](Self::wait_bootstrapped)
    /// to actually reach a usable directory; unlike
    /// [`bootstrap_raw`](Self::bootstrap_raw), the two steps are separate
    /// `await` points, so a timeout wrapped around only the second one can
    /// never strand an unowned, half-built client with detached background
    /// tasks (chanmgr/circmgr/dirmgr/ptmgr) — the caller always keeps the
    /// `TorTunnel` value and can explicitly `drop` it.
    pub fn create_unbootstrapped(config: TorClientConfig) -> Result<Self> {
        Self::create_unbootstrapped_with_mode(config, None)
    }

    fn create_unbootstrapped_with_mode(
        config: TorClientConfig,
        obfs4_iat_mode: Option<u8>,
    ) -> Result<Self> {
        // `tor_builder` mirrors `TorClient::create_bootstrapped`'s own runtime
        // lookup, but surfaces a missing/entered Tokio runtime as a
        // `TorError::BuildConfig` error instead of panicking — this app always
        // runs inside a tokio runtime, so that's consistent, not a new risk —
        // and additionally installs the fatal-shutdown observability hook
        // (see `fatal_protocol_error_hook`).
        let client = tor_builder(config)?
            .create_unbootstrapped()
            .map_err(TorError::Bootstrap)?;
        Ok(Self {
            inner: client,
            obfs4_iat_mode: Arc::new(RwLock::new(obfs4_iat_mode)),
            pre_endpoint: None,
            exit_country: None,
        })
    }

    /// Settings-based convenience mirror of `bootstrap_with`, but synchronous
    /// and without waiting for the network — parallels
    /// [`create_unbootstrapped`](Self::create_unbootstrapped) the way
    /// `bootstrap_with` parallels `bootstrap_raw`.
    pub fn create_unbootstrapped_with(settings: Settings) -> Result<Self> {
        let iat_mode = settings.obfs4_iat_mode;
        let config = build_config(&settings)?;
        let mut tunnel = Self::create_unbootstrapped_with_mode(config, iat_mode)?;
        tunnel.exit_country = parse_exit_country(settings.exit_country.as_deref())?;
        tunnel.pre_endpoint = Some(settings.pre_endpoint);
        Ok(tunnel)
    }

    /// [`create_unbootstrapped_with`](Self::create_unbootstrapped_with) for a
    /// client that never bootstraps on demand: a stream opened before
    /// [`wait_bootstrapped`](Self::wait_bootstrapped) has finished fails at
    /// once with `ErrorKind::BootstrapRequired` instead of starting a
    /// bootstrap of its own, which is what lets tests obtain that error
    /// without a network.
    pub fn create_manual_with(settings: Settings) -> Result<Self> {
        let iat_mode = settings.obfs4_iat_mode;
        let config = build_config(&settings)?;
        let client = tor_builder(config)?
            .bootstrap_behavior(BootstrapBehavior::Manual)
            .create_unbootstrapped()
            .map_err(TorError::Bootstrap)?;
        Ok(Self {
            inner: client,
            obfs4_iat_mode: Arc::new(RwLock::new(iat_mode)),
            exit_country: parse_exit_country(settings.exit_country.as_deref())?,
            pre_endpoint: Some(settings.pre_endpoint),
        })
    }

    /// Wait for the client to reach a usable directory.
    ///
    /// Safe to wrap in an external timeout: cancelling this future only
    /// abandons the *wait* — the `TorTunnel` itself (owned separately by the
    /// caller, outside this future) is untouched and can be retried or
    /// dropped explicitly afterward.
    pub async fn wait_bootstrapped(&self) -> Result<()> {
        self.inner.bootstrap().await.map_err(TorError::Bootstrap)
    }

    /// Маршрут, закреплённый за клиентом при создании из настроек; внешний `None` означает raw-конфигурацию.
    pub fn configured_pre_endpoint(&self) -> Option<Option<&Socks5PreEndpoint>> {
        self.pre_endpoint.as_ref().map(Option::as_ref)
    }

    /// Apply updated settings before bootstrap starts. The channel manager may already have
    /// warmed channels for this same client; reconfiguring the guard set makes the measured
    /// fastest candidates the first choices instead of leaving the initial bootstrap to the
    /// original config-file order. Stream timeout settings also take effect for subsequent
    /// stream requests, while requests already in progress retain their snapshot.
    /// Для Settings маршрут pre неизменен; для raw сохраняется прежнее поведение Arti.
    pub fn reconfigure_bridges(&self, settings: &Settings) -> Result<()> {
        if self
            .pre_endpoint
            .as_ref()
            .is_some_and(|original| original != &settings.pre_endpoint)
        {
            return Err(TorError::BuildConfig(
                "cannot change the pre endpoint on a shared client".to_owned(),
            ));
        }
        let config = build_config(settings)?;
        self.inner
            .reconfigure(&config, Reconfigure::AllOrNothing)
            .map_err(TorError::Reconfigure)?;
        *self
            .obfs4_iat_mode
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = settings.obfs4_iat_mode;
        Ok(())
    }

    /// Check whether `check.bridge` can carry real Tor traffic to the open internet, not
    /// merely answer a TCP handshake or open a channel.
    ///
    /// Builds a throwaway `TorTunnel` configured with exactly this one bridge, waits for it
    /// to bootstrap, then makes a live connection to `probe_target` and confirms the stream
    /// opens -- the same bar `engine.rs`'s own `verify_live_circuit` holds this app's main
    /// connection to, because a TCP-reachable or even channel-open bridge is not proof: DPI
    /// can kill the PT stream after the handshake, and a webtunnel "bridge" can be a live
    /// website with no relay behind it at all.
    ///
    /// Never touches any other `TorTunnel` -- this is a fully separate client instance, torn
    /// down when the returned future completes (success or error). `bootstrap_timeout` bounds
    /// reaching a usable directory (dominated by the candidate bridge's own PT handshake once
    /// `check.cache_dir` is shared with an already-warm client -- see
    /// [`BridgeCheckSettings::cache_dir`]); `probe_timeout` separately bounds the live circuit
    /// probe. Returns the probe's latency on success.
    pub async fn verify_bridge_reachable(
        check: BridgeCheckSettings,
        probe_target: (&str, u16),
        bootstrap_timeout: Duration,
        probe_timeout: Duration,
    ) -> Result<Duration> {
        let settings = Settings {
            bridges: vec![check.bridge],
            pt_binary: check.pt_binary,
            state_dir: Some(check.state_dir),
            cache_dir: check.cache_dir,
            disable_preemptive_circuits: true,
            ..Settings::default()
        };
        let iat_mode = settings.obfs4_iat_mode;
        let config = build_config(&settings)?;
        let tunnel = Self::create_unbootstrapped_with_mode(config, iat_mode)?;

        tokio::time::timeout(bootstrap_timeout, tunnel.wait_bootstrapped())
            .await
            .map_err(|_| TorError::BridgeCheckBootstrapTimeout(bootstrap_timeout))??;

        let started = Instant::now();
        // A single throwaway bridge's own microdescriptors can still be
        // arriving in the background when the first `connect()` attempt
        // runs (bootstrap only waits for the directory as a whole to look
        // usable, not for every relay this specific candidate might need
        // for its own exit hop -- see `verify_bridges_blocking`'s doc on
        // shared cache snapshots). That first attempt can fail with
        // "failed to obtain exit circuit" even though the guard/entry hop
        // through the candidate bridge itself is fine; a retry a couple of
        // seconds later, once more of that data has landed, often succeeds
        // where the first attempt didn't. Retried inside the same overall
        // `probe_timeout` budget, not on top of it.
        tokio::time::timeout(probe_timeout, async {
            let mut last_err = None;
            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                match tunnel.connect(probe_target.0, probe_target.1).await {
                    Ok(stream) => return Ok(stream),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(last_err.expect("loop runs at least once"))
        })
        .await
        .map_err(|_| TorError::BridgeCheckProbeTimeout(probe_timeout))??;

        Ok(started.elapsed())
    }

    fn iat_mode(&self) -> Option<u8> {
        *self
            .obfs4_iat_mode
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Settings for [`TorTunnel::verify_bridge_reachable`] -- deliberately narrower than
/// [`Settings`]: a reachability check configures exactly one bridge and never needs
/// sources/iat-mode overrides.
#[derive(Debug, Clone)]
pub struct BridgeCheckSettings {
    /// The single candidate bridge to verify; the throwaway check client is
    /// configured with exactly this one bridge and nothing else.
    pub bridge: BridgeLine,
    /// Same requirement as [`Settings::pt_binary`]: required if `bridge` uses a transport.
    pub pt_binary: Option<PathBuf>,
    /// Shared, read+write consensus/microdescriptor cache. Safe -- and strongly
    /// recommended -- to point this at an already-bootstrapped client's own cache dir: see
    /// [`Settings::cache_dir`]'s doc for why sharing it is safe and turns a from-scratch
    /// multi-minute directory fetch into a near-instant cache hit. `None` fetches fresh
    /// (slow -- only use this when no already-warm cache is available).
    pub cache_dir: Option<PathBuf>,
    /// Guard/state directory, unique to this one check. Deliberately never shared with a
    /// real client's state -- an unverified candidate bridge must never become part of
    /// anyone's real guard sample. The caller owns creating and cleaning up this directory.
    pub state_dir: PathBuf,
}

fn tor_builder(
    config: TorClientConfig,
) -> Result<arti_client::TorClientBuilder<PreferredRuntime>, TorError> {
    let runtime = PreferredRuntime::current().map_err(|error| {
        TorError::BuildConfig(format!(
            "an entered Tokio runtime is required to create a Tor client: {error}"
        ))
    })?;
    let builder = TorClient::with_runtime(runtime)
        .config(config)
        // Surface the otherwise-silent intentional shutdown as a structured
        // log line before arti calls `std::process::exit(1)`. The shutdown
        // itself is deliberately NOT disabled — it is a security measure.
        .fatal_protocol_error_handler(fatal_protocol_error_hook);
    Ok(builder)
}

#[path = "proxy/blame.rs"]
mod blame;
#[path = "client/fatal.rs"]
mod fatal;
mod post_endpoint;
#[path = "proxy/post_pool.rs"]
mod post_pool;
#[path = "proxy/probe.rs"]
mod post_probe;
mod pre_endpoint;
#[path = "proxy/stream.rs"]
mod routed_stream;
mod validate;
pub use blame::{is_pre_path_failure, PostBlame, PostFailure};
use fatal::fatal_protocol_error_hook;
pub use fatal::set_fatal_shutdown_handler;
pub use post_endpoint::{
    connect_post_proxy, connect_post_proxy_blamed, connect_post_proxy_blamed_isolated,
    connect_post_socks,
};
pub use post_pool::{spawn_post_prober, PostPools};
pub use post_probe::{probe_post_proxy, probe_proxy_direct, ProxyProbe};
pub use pre_endpoint::Socks5PreEndpoint;
pub use routed_stream::RoutedStream;
pub use socks5_proto::client::Credentials as PostSocksCredentials;
use validate::{
    parse_exit_country, validate_circuit_hops, validate_guard_spread,
    validate_min_bandwidth_percentile, validate_service_circuit_hops,
};

/// Consensus net-param overridden by [`Settings::guard_spread`]: how many
/// primary guards data circuits try.
const GUARD_SPREAD_NET_PARAM: &str = "guard-n-primary-guards-to-use";

/// The `override_net_params` entry implementing [`Settings::guard_spread`]:
/// `None` at the default `1` (stock arti behavior), `Some(n)` for 2..=3.
fn guard_spread_override(spread: u8) -> Option<i32> {
    (spread > 1).then_some(i32::from(spread))
}

/// Apply [`guard_spread_override`] to the builder. Independent of bridges:
/// applied whenever the spread is above 1, with or without them, and at
/// most once per config build (the `cbtmintimeout` override below stays
/// bridge-only and uses a different key).
fn apply_guard_spread(builder: &mut TorClientConfigBuilder, spread: u8) {
    if let Some(value) = guard_spread_override(spread) {
        builder
            .override_net_params()
            .insert(GUARD_SPREAD_NET_PARAM.into(), value);
    }
}

fn build_config(settings: &Settings) -> Result<TorClientConfig> {
    parse_exit_country(settings.exit_country.as_deref())?;
    validate_circuit_hops(settings.circuit_hops).map_err(TorError::BuildConfig)?;
    validate_service_circuit_hops(settings.service_circuit_hops).map_err(TorError::BuildConfig)?;
    validate_min_bandwidth_percentile(settings.min_bandwidth_percentile)
        .map_err(TorError::BuildConfig)?;
    validate_guard_spread(settings.guard_spread).map_err(TorError::BuildConfig)?;

    let mut builder: TorClientConfigBuilder = TorClientConfig::builder();

    let validated_pt_binary = pre_endpoint::configure_pre_endpoint(&mut builder, settings)?;
    builder
        .stream_timeouts()
        .initial_connect_timeout(settings.initial_connect_timeout);
    // Patience for slow bridges. arti's default download schedules are tuned
    // for fast public relays; over a slow/marginal obfs4 or webtunnel bridge
    // the consensus / certificates / microdescriptors arrive slowly and the
    // last few objects keep getting dropped, so the bootstrap never reaches a
    // usable directory (bridges stay `dir_info_missing` → "unsuitable to
    // purpose" → no Data guard).
    //
    // GENTLE, not aggressive. An earlier revision widened per-object
    // parallelism (consensus x10, microdesc x12) to "race many bridges at
    // once". That backfired: it opens a burst of simultaneous obfs4 channels
    // to the small bridge pool, and the bridges' flood/abuse protection
    // forcibly resets the connections (os error 10054) — exactly the network
    // flood we must avoid. C-tor is stable on these same bridges precisely
    // because it is conservative: few concurrent connections, patient retries.
    // We mirror that — keep a generous *attempts* budget (retries spread over
    // time are fine) but low concurrency so we never hammer a bridge.
    {
        let sched = builder.download_schedule();
        sched.retry_bootstrap().attempts(64);
        sched.retry_consensus().attempts(32).parallelism(2);
        sched.retry_certs().attempts(32).parallelism(2);
        sched.retry_microdescs().attempts(64).parallelism(3);
    }

    // Pin arti's state + cache under an app-local directory when asked, so
    // they are predictable, wipeable, and never shared with another arti
    // instance. A shared OS-default state dir can carry a stale guard
    // sample / cached consensus from a previous run that shadows the
    // bridges configured below (observed with webtunnel-only configs).
    if let Some(base) = &settings.state_dir {
        let join = |sub: &str| CfgPath::new(base.join(sub).to_string_lossy().into_owned());
        let cache_dir = match &settings.cache_dir {
            Some(cache) => CfgPath::new(cache.to_string_lossy().into_owned()),
            None => join("cache"),
        };
        builder
            .storage()
            .cache_dir(cache_dir)
            .state_dir(join("state"));
    }

    // Tier 2 (docs/plans/circuit-speed-plan.md): the default floor is zero, so this is a no-op
    // unless explicitly opted into.
    builder
        .path_rules()
        .circuit_hops(settings.circuit_hops)
        .service_circuit_hops(settings.service_circuit_hops)
        .min_bandwidth_percentile(settings.min_bandwidth_percentile);
    if settings.circuit_hops < 3 || settings.service_circuit_hops < 4 {
        builder
            .vanguards()
            .mode(tor_guardmgr::VanguardMode::Disabled.into());
    }

    if settings.disable_preemptive_circuits {
        builder
            .preemptive_circuits()
            .initial_predicted_ports()
            .clear();
    }

    apply_guard_spread(&mut builder, settings.guard_spread);

    if !settings.bridges.is_empty() {
        // Fast obfs4 history must not impose sub-second budgets on a slower bridge.
        builder
            .override_net_params()
            .insert("cbtmintimeout".into(), 10_000);
        for line in &settings.bridges {
            let (_serialized, bridge) = build_bridge_config_builder(line, settings.obfs4_iat_mode)?;
            builder.bridges().bridges().push(bridge);
        }

        // Collect distinct transport names that need PT support.
        let transports: BTreeSet<&str> = settings
            .bridges
            .iter()
            .filter_map(|b| b.transport.as_deref())
            .chain(settings.extra_pt_protocols.iter().map(String::as_str))
            .collect();

        if !transports.is_empty() {
            let pt_binary = validated_pt_binary
                .as_ref()
                .or(settings.pt_binary.as_ref())
                .ok_or_else(|| {
                    TorError::InvalidPt(format!(
                        "bridges use pluggable transport(s) {transports:?} but pt_binary is not set"
                    ))
                })?;
            if validated_pt_binary.is_none() && !pt_binary.exists() {
                return Err(TorError::InvalidPt(format!(
                    "pt_binary {pt_binary:?} does not exist (build it with `cargo build --bin lyrebird`)"
                )));
            }

            let mut transport = TransportConfigBuilder::default();
            let mut protocols = Vec::with_capacity(transports.len());
            for name in &transports {
                let parsed = name
                    .parse()
                    .map_err(|e| TorError::InvalidPt(format!("transport {name:?}: {e}")))?;
                protocols.push(parsed);
            }
            transport
                .protocols(protocols)
                .path(if validated_pt_binary.is_some() {
                    CfgPath::new_literal(pt_binary)
                } else {
                    CfgPath::new(pt_binary.to_string_lossy().into_owned())
                })
                .run_on_startup(true);
            builder.bridges().transports().push(transport);

            // NOTE (webtunnel): this wiring is sufficient for webtunnel
            // bridges too — they bootstrap end-to-end (verified live to
            // `{"IsTor":true}`). An earlier investigation found webtunnel
            // appearing to be "dropped" at runtime; the real cause was a
            // stale/shared arti state dir (a persisted netdir guard sample
            // + cached consensus from prior runs) keeping arti in direct
            // mode. Pinning `Settings::state_dir` to an app-local directory
            // (see above) fixed it. See docs/guide/webtunnel.md.
        }
    }

    builder
        .build()
        .map_err(|e| TorError::BuildConfig(e.to_string()))
}

#[cfg(test)]
mod tests;

// Offline: with no entered Tokio runtime every constructor must fail with
// `BuildConfig` instead of panicking.
#[cfg(test)]
#[test]
fn constructors_without_tokio_runtime_return_build_config() {
    for error in [
        TorTunnel::create_unbootstrapped(TorClientConfig::default()).err(),
        TorTunnel::create_unbootstrapped_with(Settings::default()).err(),
        TorTunnel::create_manual_with(Settings::default()).err(),
    ] {
        assert!(matches!(error, Some(TorError::BuildConfig(msg)) if msg.contains("Tokio runtime")));
    }
}
