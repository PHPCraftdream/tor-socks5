//! Startup configuration loaded from a Ktav file.
//!
//! Resolution order:
//! 1. Path from the `TOR_SOCKS5_CONFIG` env var, if set.
//! 2. `tor-socks5.ktav` in the current working directory.
//! 3. Built-in defaults (if no file is found).
//!
//! The bridge pool (`lines`, `sources`, thresholds) lives in its own file
//! next to the main config, `<stem>.bridges.ktav` ([`Config::bridges_path`]),
//! and the onion services (nickname, key, address, ports) in
//! `<stem>.onion.ktav` ([`Config::onion_path`]).
//! A config in the old layout is rejected at load with the command that
//! converts it ([`migrate_config`]).
//!
//! This schema is shared with the Android JNI FFI crate via this crate.
#![warn(missing_docs)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::{env, fs};

use anyhow::{Context, Result};
use bridge_line::BridgeLine;
use bridge_probe::{bridge_identity, usable_for_tor, BridgeIdentity};
use serde::{Deserialize, Serialize};

#[path = "layout/bridges_file.rs"]
mod bridges_file;
#[path = "layout/legacy.rs"]
mod legacy;
#[path = "sections/log.rs"]
mod log;
pub use log::{LogConfig, LogOutput};
#[path = "sections/listen_addresses.rs"]
mod listen_addresses;
#[path = "sections/onion_services.rs"]
mod onion_services;
pub use onion_services::{
    check_group_args, GroupArgsError, IdentityKey, OnionServiceEntry, OnionServicePort,
};
#[path = "layout/migrate.rs"]
mod migrate;
#[path = "onion/file.rs"]
mod onion_file;
#[path = "sections/override_patterns.rs"]
mod override_patterns;
use listen_addresses::listen_addresses;
pub use migrate::{migrate_config, MigrationOutcome, MigrationReport};
use override_patterns::override_patterns;
#[path = "layout/tor.rs"]
mod tor;
pub use tor::TorConfig;

/// Реэкспорт, чтобы обвязке auth/dns-server/CLI/FFI хватало одного пути
/// импорта (`proxy_config::...`) для типов клиентского ACL.
pub use client_acl::{
    resolve_pool, AllowedClients, AllowedClientsError, ClientAccessConfig, PoolOverride, ProxyPool,
    Socks5Endpoint,
};
const ENV_VAR: &str = "TOR_SOCKS5_CONFIG";
const DEFAULT_FILE: &str = "tor-socks5.ktav";
pub(crate) static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// The full startup configuration, loaded from a Ktav file (see the module
/// docs for the resolution order: `TOR_SOCKS5_CONFIG` env var, then
/// `tor-socks5.ktav` in the current working directory, then built-in
/// defaults). Every section has defaults, so a file setting only `listen`
/// parses. Load with [`Config::load_with_override`], write with
/// [`Config::write`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Local addresses the SOCKS5 listeners bind to, one listener per
    /// address. The canonical Ktav form is a block array:
    ///
    /// ```text
    /// listen: [
    ///     127.0.0.1:1080
    /// ]
    /// ```
    ///
    /// For compatibility a single scalar string (`listen:
    /// 127.0.0.1:1080`) is also accepted. In either form, an entry such as
    /// `127.0.0.1,localhost:1080` expands to both hosts with the final port.
    /// Shorthand requires nonempty hosts and a decimal port in 1..=65535;
    /// IPv6 hosts must be bracketed (`[::1],127.0.0.1:1080`). Use Ktav's
    /// literal-string marker for entries starting with `[` (`listen::
    /// [::1],127.0.0.1:1080`, or `:: [::1],127.0.0.1:1080` in a list).
    /// Ordinary entries without commas are unchanged, including port 0. Exact
    /// duplicates are removed after expansion, keeping the first address.
    /// Serialization always writes the expanded list. An empty list parses
    /// but is rejected when the server starts (fail fast).
    #[serde(deserialize_with = "listen_addresses")]
    pub listen: Vec<String>,
    /// Logging configuration.
    pub log: LogConfig,
    /// Bridges configuration. Not part of the main config file: it is read
    /// from and written to the bridges file ([`Config::bridges_path`]); a
    /// `bridges` key in the main file is the old layout and is rejected.
    #[serde(skip)]
    pub bridges: BridgesConfig,
    /// Stale-channel watchdog configuration.
    pub watchdog: WatchdogConfig,
    /// Background bridge-channel warming pool configuration.
    pub warm_pool: WarmPoolConfig,
    /// Periodic connection-health summary logging configuration.
    pub conn_health: ConnHealthConfig,
    /// Optional upstream SOCKS5 proxy used as the egress instead of Tor.
    pub upstream: UpstreamConfig,
    /// Необязательный пул прокси (SOCKS5 или HTTP CONNECT) для соединений к сети Tor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_proxies: Option<client_acl::ProxyPool>,
    /// Необязательный пул прокси для соединений через Tor к целевому адресу.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_proxies: Option<client_acl::ProxyPool>,
    /// Local SOCKS5 (RFC 1929) authentication for the listener. Used by
    /// both the CLI and the Android JNI FFI crate — see [`AuthConfig`].
    pub auth: AuthConfig,
    /// Destination policy enforced by the local SOCKS5 listener.
    pub security: SecurityConfig,
    /// Name-resolution policy used by bridge reachability probes.
    pub dns: DnsConfig,
    /// Onion-service circuit length (2 or 3 hops, default 3). Ordinary exit circuits are always 3 hops.
    pub tor: TorConfig,
    /// Optional local DNS server (plain UDP/TCP wire format) answering
    /// client queries through public DoH providers reached over the live
    /// Tor tunnel. See [`DnsServerConfig`].
    pub dns_server: DnsServerConfig,
    /// Onion services published by this proxy (see [`OnionServiceEntry`]).
    /// Not part of the main config file: they are read from and written to
    /// the onion services file ([`Config::onion_path`]); an `onion_services`
    /// key in the main file is the old layout and is rejected. Default empty.
    #[serde(skip)]
    pub onion_services: Vec<OnionServiceEntry>,
}

/// Name-resolution policy for bridge probes. DoH is deliberately the default:
/// it avoids relying on a carrier-provided DNS server which may be blocked or
/// tampered with. System DNS is an explicit opt-in fallback.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// Resolve bridge hostnames through the built-in multi-provider DoH pool.
    pub doh_enabled: bool,
    /// If DoH cannot resolve a name, also try the operating-system resolver.
    pub system_fallback: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            doh_enabled: true,
            system_fallback: false,
        }
    }
}

impl DnsConfig {
    /// Map this section onto [`bridge_probe::ResolverPolicy`] for the
    /// bridge-reachability prober.
    pub fn resolver_policy(self) -> bridge_probe::ResolverPolicy {
        bridge_probe::ResolverPolicy {
            doh_enabled: self.doh_enabled,
            system_fallback: self.system_fallback,
        }
    }
}

/// Optional local DNS listener for **client** queries. Do not confuse this
/// with [`DnsConfig`] (`dns.*`): that section is the name-resolution policy
/// used by BRIDGE reachability probes, which resolve bridge hostnames
/// directly, before Tor is up. This section (`dns_server.*`) is the
/// optional local DNS server that CLIENT queries hit, with every upstream
/// DoH exchange tunnelled through the live Tor circuit. Default OFF —
/// see [`DnsServerConfig::enabled`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct DnsServerConfig {
    /// Master switch. Default `false` — opt-in: enabling it opens a local
    /// UDP/TCP listener and tunnels client DNS through Tor.
    pub enabled: bool,
    /// Local `host:port` bind addresses for the DNS listener — one UDP+TCP
    /// listener pair is bound per address. The canonical Ktav form is a
    /// block array:
    ///
    /// ```text
    /// dns_server.listen: [
    ///     127.0.0.1:15353
    /// ]
    /// ```
    ///
    /// For compatibility a single scalar string (`dns_server.listen:
    /// 127.0.0.1:15353`) is also accepted. Comma shorthand uses the final
    /// port for every host (`127.0.0.1,[::1]:15353`); validation, stable
    /// deduplication and expanded-list serialization follow [`Config::listen`].
    /// Default `127.0.0.1:15353` — deliberately not 53, a privileged port
    /// that needs root/administrator to bind.
    #[serde(deserialize_with = "listen_addresses")]
    pub listen: Vec<String>,
    /// When `true`, the built-in DoH provider list is dropped from the pool
    /// entirely and only [`Self::custom_doh_providers`] remains — the escape
    /// hatch for an operator who wants full control over which resolvers
    /// see their queries. Default `false`.
    pub disable_builtin_providers: bool,
    /// User-added DoH providers merged after the built-ins (the only pool
    /// when [`Self::disable_builtin_providers`] is set). Default empty.
    pub custom_doh_providers: Vec<DohProviderConfig>,
    /// Per-hostname exceptions to the default DoH-over-Tor resolution.
    /// Entries are checked in list order against each queried hostname; the
    /// first matching pattern wins, and a host matching no pattern falls
    /// through to the default DoH-over-Tor pool. Default empty — the
    /// security posture ("queries leave the machine only inside the Tor
    /// tunnel") is unchanged unless an operator explicitly opts a host in.
    pub overrides: Vec<DnsOverrideConfig>,
    /// Какие IP-адреса клиентов могут опрашивать локальный DNS-слушатель.
    /// Ключ Ktav `dns_server.client_access.allowed_clients`: одна скалярная
    /// строка в грамматике [`AllowedClients`]. По умолчанию `*` (разрешить
    /// всё). Экземпляр независим от `security.client_access`: слушатели
    /// ограничиваются раздельно и могут пускать разных клиентов.
    pub client_access: ClientAccessConfig,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: vec!["127.0.0.1:15353".to_owned()],
            disable_builtin_providers: false,
            custom_doh_providers: Vec::new(),
            overrides: Vec::new(),
            client_access: ClientAccessConfig::default(),
        }
    }
}

/// One operator-configured DoH provider for the [`DnsServerConfig`] pool.
/// A pure serde configuration type — NOT a re-export or wrapper of the
/// dns-server crate's `DohProvider`: proxy-config must not depend on
/// dns-server, so converting into a runnable `dns_server::DohProvider` is
/// the caller's job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DohProviderConfig {
    /// IPv4/IPv6 literal the DoH exchange's TCP connection is opened to
    /// THROUGH TOR — the hostname is never resolved locally.
    pub ip: String,
    /// Hostname used only for TLS SNI and the HTTP `Host` header.
    pub hostname: String,
    /// DoH endpoint path, usually `/dns-query`.
    pub path: String,
}

/// Which resolver a [`DnsOverrideConfig`] entry routes a hostname to.
/// Deliberately no `Default` impl: a resolver must be named explicitly in
/// every override entry. A silent default here would hand operators a way
/// to bypass the DoH-over-Tor pool without noticing — opting a host out
/// of tunnelled resolution must always be a conscious, spelled-out choice.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsOverrideKind {
    /// The operating system's own resolver. May leak the queried hostname
    /// outside the Tor tunnel — this is exactly the escape hatch the
    /// operator is opting into for this host.
    System,
    /// A specific plain DNS server, given as [`DnsOverrideConfig::server`]
    /// in the same entry.
    Dns,
}

/// One per-hostname exception to the default DoH-over-Tor resolution
/// (see [`DnsServerConfig::overrides`]). A pure serde configuration type —
/// like [`DohProviderConfig`], converting it into runtime behaviour is the
/// caller's job.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsOverrideConfig {
    /// Hostname globs sharing this entry's resolver: `*` matches any run of
    /// characters (including none), matched case-insensitively against the
    /// whole queried hostname. No `*` present => exact-hostname match. The
    /// canonical form is a list (`patterns: [*.ru, *.example.com]`); a lone
    /// string is read as a one-element list. The old single-mask key
    /// `pattern` is gone: a config that still uses it is rejected at load.
    /// Masks are checked in list order and serialization writes the list.
    #[serde(deserialize_with = "override_patterns")]
    pub patterns: Vec<String>,
    /// Where this host's resolution goes instead of the default
    /// DoH-over-Tor pool: `system` (OS resolver) or `dns` (a specific
    /// plain DNS server). Required in every entry — there is no default.
    pub resolver: DnsOverrideKind,
    /// `ip:port` of the plain DNS server, required (non-empty, valid)
    /// when `resolver` is `dns`; must be empty when `resolver` is `system`.
    /// Deliberately a plain string here: validating it is NOT this crate's
    /// job — the conversion into the runtime engine validates it.
    pub server: String,
}

/// Security policy for destinations accepted by the local SOCKS5 listener.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    /// Reject `.onion` destinations before a Tor stream is opened. Enabled by default;
    /// set to `false` only when onion access is explicitly desired.
    pub block_onion: bool,
    /// Какие IP-адреса клиентов могут подключаться к локальному SOCKS5-слушателю.
    /// Ключ Ktav `security.client_access.allowed_clients`: одна скалярная
    /// строка в грамматике [`AllowedClients`] (точные IP, wildcards,
    /// `loopback`, `*`). По умолчанию `*` (разрешить всё) — старые конфиги
    /// без ключа сохраняют поведение; явно пустая строка — ошибка загрузки.
    /// Сериализация пишет исходную строку, орфография оператора сохраняется
    /// при round-trip.
    pub client_access: ClientAccessConfig,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            block_onion: true,
            client_access: ClientAccessConfig::default(),
        }
    }
}

/// Controls whether — and from where — the SOCKS5 listener loads its
/// RFC 1929 USERNAME/PASSWORD user registry.
///
/// This is primarily an **Android affordance**: the CLI already derives
/// its users-file path purely from `--config`/`$TOR_SOCKS5_CONFIG`
/// (`auth::UsersConfig::resolve_path`, `{config_stem}.users.ktav` next
/// to the main config) and never needed a config field for it — a users
/// file simply existing is enough to switch the listener from anonymous
/// NO_AUTH to USER/PASS. Android's Kotlin side, however, benefits from
/// an explicit, discoverable knob in the same Ktav file it already
/// writes for `nativeStart`, rather than relying on an implicit
/// sibling-file convention it would have to reverse-engineer.
///
/// Both fields are optional and additive: an absent `auth` section
/// preserves today's behaviour exactly (registry auto-discovered next
/// to the config, empty registry means anonymous access).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// Master switch. Default `true`: when a non-empty users registry is
    /// found, the listener requires USER/PASS. Set to `false` to force
    /// anonymous NO_AUTH even if a users file is present (e.g. to
    /// temporarily disable auth without deleting the registry).
    pub enabled: bool,
    /// Optional explicit path to the `.users.ktav` registry, relative to
    /// the process's current directory or absolute. Empty (the default)
    /// falls back to the standard convention:
    /// `auth::UsersConfig::resolve_path(config_path)` — same directory
    /// and stem as the main config, `.users.ktav` suffix.
    pub users_file: String,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            users_file: String::new(),
        }
    }
}

/// An upstream SOCKS5 proxy the angel can forward through instead of
/// dialing out via Tor. When `enabled`, the Tor bootstrap is skipped
/// entirely and every accepted CONNECT is chained
/// `client -> us -> upstream -> target`.
///
/// `username`/`password` are optional RFC 1929 credentials presented to
/// the upstream; leave them empty for an unauthenticated upstream.
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Master switch. CLI flags can still override this at runtime.
    pub enabled: bool,
    /// Upstream proxy address, `host:port` (e.g. `127.0.0.1:9050`).
    pub address: String,
    /// RFC 1929 username; empty means "no authentication".
    pub username: String,
    /// RFC 1929 password; only meaningful when `username` is set.
    pub password: String,
}

impl std::fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamConfig")
            .field("enabled", &self.enabled)
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Stale-channel watchdog: detects Tor channels left half-open by a
/// silent network change (no carrier/IEEE event reaches arti, so
/// `tor-chanmgr` never expires the channel and `TorClient::connect`
/// keeps failing against a dead guard) and rebuilds the `TorClient`
/// without restarting the process. See `tor_watchdog.rs`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchdogConfig {
    /// Master switch. Default `true`.
    pub enabled: bool,
    /// Seconds between watchdog checks. Default `45` (every check reads
    /// a few atomics and the bridge store — cheap enough to run this
    /// often).
    pub check_interval_secs: u64,
    /// Seconds without a successful Tor `connect` (while attempts are
    /// still being made) before the watchdog rebuilds the `TorClient`.
    /// Default `180` (3 min): long enough to ride out a slow circuit
    /// build, short enough that a user does not sit on dead channels
    /// for many minutes.
    pub stale_after_secs: u64,
    /// Minimum seconds between two `TorClient` rebuilds. Default `300`
    /// (5 min): if a rebuild did not help (a real network block, not a
    /// stale channel), this prevents a rebuild storm.
    pub rebuild_cooldown_secs: u64,
    /// **Soft-failover degradation threshold.** A configured bridge whose
    /// `circuit_fails` (per `bridge_store.rs`'s already-existing circuit-
    /// layer observation, itself rate-limited by
    /// `bridges.circuit_observation_window_mins`) reaches this many
    /// consecutive failures is considered "degraded enough to consider
    /// switching away from". Default `3` — deliberately lower than
    /// `bridges.max_circuit_fails`'s default of `5` (which prunes the
    /// bridge outright): failing over is a much cheaper, fully reversible
    /// action than pruning, so it can fire on a smaller sample. See
    /// `tor_watchdog.rs`'s `should_signal_failover`.
    pub failover_min_circuit_fails: u32,
    /// **Soft-failover health margin.** A healthier alternative must have
    /// at least this many *fewer* `circuit_fails` than the degraded bridge
    /// before the watchdog signals arti's guard manager away from it —
    /// prevents flapping between two bridges whose health is roughly tied.
    /// Default `2`.
    pub failover_min_margin: u32,
    /// Minimum seconds between two soft-failover signals for the **same**
    /// bridge — rate-limits `TorTunnel::signal_bridge_failure` the same
    /// way `rebuild_cooldown_secs` rate-limits channel termination, so a
    /// bridge hovering right at the threshold does not get signalled every
    /// watchdog tick. Default `600` (10 min).
    pub failover_signal_cooldown_secs: u64,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_interval_secs: 45,
            stale_after_secs: 180,
            rebuild_cooldown_secs: 300,
            failover_min_circuit_fails: 3,
            failover_min_margin: 2,
            failover_signal_cooldown_secs: 600,
        }
    }
}

/// Background bridge-channel warming pool: periodically opens (or reuses)
/// channels to the top-N healthiest candidate bridges, ahead of any circuit
/// actually needing them. See `bridge_warmer.rs`.
///
/// This is prep work only — it does not switch egress between bridges (that
/// is a separate, not-yet-built feature). Warming a channel just seeds
/// `tor-chanmgr`'s own identity-keyed channel cache (see
/// `vendor/tor-chanmgr/src/mgr/state.rs`) so that if arti's guard manager
/// later builds a circuit through the same bridge, it reuses the
/// already-open channel instead of paying for a fresh handshake on the hot
/// path.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WarmPoolConfig {
    /// Master switch. Default `false` — opt-in: this feature changes
    /// nothing about which bridge carries traffic, but it does open extra
    /// background channels, so it stays off until explicitly enabled.
    pub enabled: bool,
    /// How many of the healthiest candidate bridges to keep warm. Default
    /// `3`.
    pub pool_size: usize,
    /// Seconds between warming passes. Default `60`.
    pub refresh_interval_secs: u64,
}

impl Default for WarmPoolConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pool_size: 3,
            refresh_interval_secs: 60,
        }
    }
}

/// Periodic connection-health summary: once per `interval_secs`, drains a
/// rolling window of accept-loop counters (new connections, successful Tor
/// establishments, and errors by ConnErrorKind) into one
/// structured `info!("conn health")` line and resets them for the next
/// window. See `conn_health.rs`.
///
/// Unlike [`WarmPoolConfig`], this is pure observation — it reads counters
/// already bumped on the hot path and never touches the network or the Tor
/// client, so it is safe to enable by default.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnHealthConfig {
    /// Master switch. Default `true` — pure observation, safe by default.
    pub enabled: bool,
    /// Seconds between summary logs. Default `60`.
    pub interval_secs: u64,
}

impl Default for ConnHealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 60,
        }
    }
}

/// Bridge pool configuration (`bridges.*` keys): raw bridge lines plus
/// fetch sources, seed/auto-fetch behavior, and the TCP- and circuit-layer
/// health thresholds that drive pruning. Raw `lines` are parsed and
/// deduplicated by [`BridgesConfig::parsed`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BridgesConfig {
    /// Bridge lines in standard `torrc` format (e.g.
    /// `obfs4 IP:PORT FINGERPRINT cert=... iat-mode=0`). Stored verbatim
    /// for ergonomics; use [`BridgesConfig::parsed`] to obtain typed,
    /// deduplicated `BridgeLine`s ready for the rest of the pipeline.
    pub lines: Vec<String>,
    /// HTTPS endpoints fetched by `tor-socks5 bridges fetch`.
    pub sources: Vec<BridgeSource>,
    /// If no configured `lines` are reachable at startup, try bridges from
    /// the optional `<stem>.seeds` file next to the main config. Default `true`.
    pub use_seeds: bool,
    /// After bootstrap, if fewer than `min_alive` bridges are usable,
    /// fetch fresh bridges from `sources` in the background and merge the
    /// live ones into the config for the next start. Default `true`.
    pub auto_fetch: bool,
    /// Threshold for `auto_fetch`: enrich the config when the number of
    /// reachable bridges at startup is below this. Default `8`.
    ///
    /// A generous default is the cheap baseline of "active health
    /// observation": arti's guard manager itself drops guards it can't
    /// use, so keeping a healthy buffer of TCP-reachable bridges in the
    /// config lets arti settle on a working subset on its own, even when
    /// some of those bridges are bootstrap-only or have stale fingerprints.
    pub min_alive: usize,
    /// Maximum size, in MiB, of a single bridge-list response downloaded
    /// from a `sources` URL. A response larger than this is rejected (the
    /// whole source is skipped). Bounds in-memory buffering per fetch —
    /// does NOT affect proxied user traffic. Default `64`.
    pub max_body_mib: usize,
    /// A bridge that fails reachability probes this many times is removed
    /// from the config and the health store. Default `24`.
    pub max_fails: u32,
    /// The failure counter for a bridge is bumped at most once per this
    /// many minutes (so a burst of retries counts once). Default `60`.
    pub fail_window_mins: u64,
    /// How often (minutes) the background task re-probes our bridges and,
    /// if we are short on healthy ones, fetches more. `0` disables the
    /// periodic task. Default `60`. Kept generous to avoid network flood.
    pub recheck_interval_mins: u64,
    /// **Circuit-layer pruning threshold.** A bridge that passes TCP
    /// reachability probes but accumulates this many consecutive
    /// circuit-layer failures (per arti's per-guard usability events) is
    /// removed from the config and the health store. Default `5` —
    /// roughly the number of independent failure observations needed to
    /// trust that a bridge is structurally unusable (descriptor stale,
    /// fingerprint mismatch) rather than victim of a transient outage.
    pub max_circuit_fails: u32,
    /// The circuit-failure counter for a bridge is bumped at most once
    /// per this many minutes — arti retries quickly, and without rate
    /// limiting every retry would be counted as a fresh failure. Default
    /// `30`, half of `fail_window_mins` because circuit signals arrive
    /// more frequently than TCP probes.
    pub circuit_observation_window_mins: u64,
    /// Override `iat-mode` on every obfs4 bridge line (`0` off, `1` on,
    /// `2` paranoid). obfs4's inter-arrival-time randomiser reshapes the
    /// packet-size/timing distribution that a statistical or ML-based DPI
    /// classifier fingerprints; virtually every published bridge line ships
    /// `iat-mode=0`, so it can only be turned on here. `0` (default) keeps
    /// each line's published value. Costs latency and throughput.
    #[serde(default)]
    pub iat_mode: u8,
    /// Preferred pluggable transport: `any` (default), `obfs4`, or
    /// `webtunnel`.
    ///
    /// Censorship is transport-specific — a network that fingerprints and
    /// kills obfs4 streams often passes webtunnel untouched, because the
    /// latter is indistinguishable from ordinary HTTPS. This is a
    /// *preference*, not a restriction: bridges of the named transport are
    /// tried first, and the complete pool stays available as fallback, so a
    /// choice that turns out to have no working bridges cannot strand the
    /// client.
    #[serde(default = "default_bridge_transport")]
    pub transport: String,
}

/// Default for [`BridgesConfig::transport`]: no preference.
fn default_bridge_transport() -> String {
    "any".to_owned()
}

impl BridgesConfig {
    /// [`iat_mode`](Self::iat_mode) as an override, or `None` to keep each
    /// bridge line's published value. Values above `2` are not defined by
    /// obfs4 and are ignored rather than passed through to the transport.
    pub fn iat_mode_override(&self) -> Option<u8> {
        match self.iat_mode {
            1 | 2 => Some(self.iat_mode),
            _ => None,
        }
    }

    /// [`transport`](Self::transport) as a transport name, or `None` for no
    /// preference. Unrecognised values are treated as "no preference" rather
    /// than silently matching nothing.
    pub fn preferred_transport(&self) -> Option<&str> {
        match self.transport.trim().to_ascii_lowercase().as_str() {
            "obfs4" => Some("obfs4"),
            "webtunnel" => Some("webtunnel"),
            _ => None,
        }
    }
}

/// An HTTPS endpoint to fetch a bridge list from. The minimal form is just
/// `{ url: https://... }`; `label`, `headers`, `cookies`, and
/// `allow_credentials_cross_origin` are optional. `headers`/`cookies` let a
/// source be hit in a custom way (an API token, a session cookie, etc.).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BridgeSource {
    /// Human-readable label for logs. Optional.
    #[serde(default)]
    pub label: String,
    /// HTTPS endpoint. Required.
    pub url: String,
    /// Extra request headers, each a full `Name: Value` line. Optional.
    #[serde(default)]
    pub headers: Vec<String>,
    /// Cookies, each a `name=value` pair (folded into one `Cookie:` header). Optional.
    #[serde(default)]
    pub cookies: Vec<String>,
    /// Send this source's `headers`/`cookies` to redirect targets on a different
    /// origin (different host or port). Default `false` — they go only to the
    /// origin of `url`; a redirect to another origin is followed without them.
    /// Opt in only for a redirect chain you control or trust.
    #[serde(default)]
    pub allow_credentials_cross_origin: bool,
}

/// Arti's native keystore directory for a config path: `<config file's
/// parent>/arti-data/state/keystore`. This matches what the running
/// server hands to arti: arti pins its keystore under its state dir,
/// and the state dir is `<config dir>/arti-data`.
pub fn arti_keystore_dir(config_path: &Path) -> PathBuf {
    let base = match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    base.join("arti-data").join("state").join("keystore")
}

/// Bridge-list collectors shipped as defaults, as `(label, url)`.
///
/// Public, regenerated automatically, and reachable over plain HTTPS — they are
/// fetched through the running tunnel, so one blocked locally is still usable.
/// The `_tested` variants are listed alongside the full ones: they are much
/// smaller and pre-filtered upstream, which gives a fresh client a usable pool
/// before it has probed anything itself.
///
/// All three collectors read the Tor Project's own distribution, so they
/// overlap heavily (about 210 distinct WebTunnel bridges across all of them);
/// several are listed because each also tests and refreshes on its own
/// schedule. The Tor Browser built-in lists are not here: their URL no longer
/// exists upstream.
pub fn default_bridge_sources() -> &'static [(&'static str, &'static str)] {
    &[
        // scriptzteam v2 — successor to the original collector, regenerated daily.
        (
            "scriptzteam-v2-webtunnel",
            "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/webtunnel.txt",
        ),
        (
            "scriptzteam-v2-webtunnel-tested",
            "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/webtunnel_tested.txt",
        ),
        (
            "scriptzteam-v2-obfs4",
            "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/obfs4.txt",
        ),
        // Delta-Kronecker — same layout, regenerated hourly.
        (
            "delta-webtunnel",
            "https://raw.githubusercontent.com/Delta-Kronecker/Tor-Bridges-Collector/main/bridge/webtunnel.txt",
        ),
        (
            "delta-webtunnel-tested",
            "https://raw.githubusercontent.com/Delta-Kronecker/Tor-Bridges-Collector/main/bridge/webtunnel_tested.txt",
        ),
        (
            "delta-obfs4",
            "https://raw.githubusercontent.com/Delta-Kronecker/Tor-Bridges-Collector/main/bridge/obfs4.txt",
        ),
        // OnionHop — a derivative of the Delta layout, also hourly.
        (
            "onionhop-webtunnel",
            "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/webtunnel.txt",
        ),
        (
            "onionhop-webtunnel-tested",
            "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/webtunnel_tested.txt",
        ),
        (
            "onionhop-obfs4",
            "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/obfs4.txt",
        ),
    ]
}

impl Default for BridgesConfig {
    fn default() -> Self {
        Self {
            lines: Vec::new(),
            // Several independent collectors rather than one, and freshness over
            // size: webtunnel bridges run on volunteers' own web servers and
            // rotate constantly, so a list that has not been regenerated in
            // weeks is mostly dead entries. The original scriptzteam repo had
            // gone 27 days without an update while its v2 successor and two
            // other collectors were regenerating daily; keeping only the former
            // is what left the pool without a single live webtunnel bridge.
            sources: default_bridge_sources()
                .iter()
                .map(|(label, url)| BridgeSource {
                    label: (*label).into(),
                    url: (*url).into(),
                    headers: Vec::new(),
                    cookies: Vec::new(),
                    allow_credentials_cross_origin: false,
                })
                .collect(),
            use_seeds: true,
            auto_fetch: true,
            min_alive: 8,
            max_body_mib: 64,
            max_fails: 24,
            fail_window_mins: 60,
            recheck_interval_mins: 60,
            max_circuit_fails: 5,
            circuit_observation_window_mins: 30,
            iat_mode: 0,
            transport: default_bridge_transport(),
        }
    }
}

/// Outcome of parsing the raw bridge-line strings from the config.
#[derive(Debug, Default)]
pub struct ParsedBridges {
    /// Parsed bridge lines in first-occurrence order, deduplicated by full
    /// [`bridge_probe::BridgeIdentity`]; documentation/local-only addresses
    /// are already dropped (counted in `rejected`).
    pub bridges: Vec<BridgeLine>,
    /// How many lines were dropped as duplicates of an earlier line (the
    /// first occurrence wins).
    pub duplicates: usize,
    /// Bridge lines that parsed successfully but use documentation/local-only
    /// addresses and were therefore ignored.
    pub rejected: usize,
    /// DNS resolution hints carried alongside the bridge lines (see
    /// `bridge_probe::DnsHint`), e.g. from a QR-shared bridge whose exporter
    /// already had it resolved. Already scope-checked: only hints whose host
    /// matches one of `bridges`' own targets survive -- a hint for anything
    /// else (in particular, one of this app's own collateral-freedom source
    /// domains) is dropped rather than trusted, since nothing here vouches
    /// for `lines`' origin.
    pub dns_hints: Vec<bridge_probe::DnsHint>,
}

impl BridgesConfig {
    /// Parse the raw config strings into `BridgeLine`s, dropping any
    /// duplicates by the full [`BridgeIdentity`]. The first occurrence wins;
    /// subsequent ones contribute to `duplicates`.
    ///
    /// `lines` may also contain DNS-hint directives (see
    /// [`bridge_probe::DNS_HINT_PREFIX`]) interleaved with bridge lines --
    /// these are diverted before the per-line `BridgeLine::from_str` below,
    /// which would otherwise reject them as invalid bridges.
    pub fn parsed(&self) -> Result<ParsedBridges> {
        let mut bridges = Vec::with_capacity(self.lines.len());
        let mut hint_lines: Vec<&str> = Vec::new();
        let mut seen: HashSet<BridgeIdentity> = HashSet::new();
        let mut duplicates = 0usize;
        let mut rejected = 0usize;
        for (idx, line) in self.lines.iter().enumerate() {
            if line.starts_with(bridge_probe::DNS_HINT_PREFIX) {
                hint_lines.push(line);
                continue;
            }
            let parsed: BridgeLine = line
                .parse()
                .with_context(|| format!("invalid bridge at index {idx}: {line:?}"))?;
            if !usable_for_tor(&parsed) {
                rejected += 1;
                continue;
            }
            let key = bridge_identity(&parsed);
            if seen.insert(key) {
                bridges.push(parsed);
            } else {
                duplicates += 1;
            }
        }

        // Scope check: a hint only survives if its host is one this same
        // batch of bridges actually needs resolved. This is what makes it
        // safe to carry hints through an untrusted, unsigned channel like a
        // scanned QR code -- the worst an attacker can do is offer a bad IP
        // for a bridge they already control the line of, which Tor's own
        // relay-fingerprint check turns into a failed handshake, not a
        // compromise. Without this check, the same channel could poison the
        // cache for an unrelated hostname (e.g. this app's own
        // collateral-freedom bridge-list sources).
        let known_hosts: HashSet<String> = bridges
            .iter()
            .filter_map(bridge_probe::dns_hostname_of)
            .collect();
        let dns_hints: Vec<bridge_probe::DnsHint> = hint_lines
            .iter()
            .filter_map(|line| bridge_probe::parse_dns_hint_line(line))
            .filter(|hint| known_hosts.contains(&hint.host))
            .collect();

        Ok(ParsedBridges {
            bridges,
            duplicates,
            rejected,
            dns_hints,
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: vec!["127.0.0.1:1080".to_string()],
            log: LogConfig::default(),
            bridges: BridgesConfig::default(),
            watchdog: WatchdogConfig::default(),
            warm_pool: WarmPoolConfig::default(),
            conn_health: ConnHealthConfig::default(),
            upstream: UpstreamConfig::default(),
            pre_proxies: None,
            post_proxies: None,
            auth: AuthConfig::default(),
            security: SecurityConfig::default(),
            dns: DnsConfig::default(),
            tor: TorConfig::default(),
            dns_server: DnsServerConfig::default(),
            onion_services: Vec::new(),
        }
    }
}

/// Outcome of [`Config::load`]: where the values came from.
pub enum Loaded {
    /// The configuration was read from `path` on disk.
    FromFile {
        /// File the configuration was parsed from: whichever path won the
        /// [`Config::load_with_override`] resolution order — the CLI
        /// override, the env-var path, or the default file.
        path: PathBuf,
        /// The parsed configuration values.
        config: Config,
    },
    /// Reserved for an explicit "skip file IO" code path; not used by
    /// `Config::load` after the default-file-autocreate behaviour was
    /// added, but kept so external callers can still bypass disk.
    #[allow(dead_code)]
    Defaults(Config),
}

impl Loaded {
    /// Consumes the load outcome and returns the [`Config`] it carries,
    /// regardless of where it came from.
    pub fn into_config(self) -> Config {
        match self {
            Loaded::FromFile { config, .. } => config,
            Loaded::Defaults(config) => config,
        }
    }
}

impl Config {
    /// Load configuration following the resolution order described in the
    /// module docs. Side-effect: when the default file (`tor-socks5.ktav`
    /// in CWD) is missing, write out a fresh default and continue with
    /// that path — so the user gets a template they can edit instead of
    /// silently running on built-in defaults.
    #[allow(dead_code)]
    pub fn load() -> Result<Loaded> {
        Self::load_with_override(None)
    }

    /// Like [`load`](Self::load), but a CLI `--config` path takes
    /// precedence over both the env var and the default-file fallback.
    pub fn load_with_override(cli_override: Option<&Path>) -> Result<Loaded> {
        if let Some(path) = cli_override {
            let config = Self::from_file(path)
                .with_context(|| format!("loading config from {}", path.display()))?;
            return Ok(Loaded::FromFile {
                path: path.to_path_buf(),
                config,
            });
        }
        if let Some(path) = env::var_os(ENV_VAR) {
            let path = PathBuf::from(path);
            let config = Self::from_file(&path)
                .with_context(|| format!("loading config from {}", path.display()))?;
            return Ok(Loaded::FromFile { path, config });
        }

        let default_path = PathBuf::from(DEFAULT_FILE);
        if !default_path.exists() {
            let fresh = Config::default();
            fresh.write(&default_path).with_context(|| {
                format!("creating default config at {}", default_path.display())
            })?;
        }

        let config = Self::from_file(&default_path)
            .with_context(|| format!("loading config from {}", default_path.display()))?;
        Ok(Loaded::FromFile {
            path: default_path,
            config,
        })
    }

    /// The config file a load with this CLI override would read: the
    /// override, else the `TOR_SOCKS5_CONFIG` env var, else `tor-socks5.ktav`
    /// in the current directory. Does not touch the disk.
    pub fn resolve_path(cli_override: Option<&Path>) -> PathBuf {
        cli_override
            .map(Path::to_path_buf)
            .or_else(|| env::var_os(ENV_VAR).map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_FILE))
    }

    fn from_file(path: &Path) -> Result<Self> {
        persist_lock::cleanup_temp_files(path);
        persist_lock::cleanup_temp_files(&Self::bridges_path(path));
        let src = fs::read_to_string(path).context("read config file")?;
        legacy::check(&src, path)?;
        let mut cfg: Config = ktav::from_str(&src).context("parse Ktav config")?;
        cfg.bridges = bridges_file::load(path)?;
        cfg.onion_services = onion_file::load(path)?;
        Ok(cfg)
    }

    /// Serialise to a Ktav file via [`persist_lock::TempFileGuard`]: a
    /// sibling temp whose name embeds pid + a monotonic counter for
    /// uniqueness, held under an advisory exclusive lock for the whole
    /// create→rename span, so a reader's cleanup only deletes a temp whose
    /// owner provably died (the kernel releases the lock on death). The
    /// final rename is atomic: readers see either the old or the new full
    /// file, never a torn state.
    ///
    /// Writes the bridges file first, then the main config (without the
    /// bridge pool); see [`Config::write_bridges`] to touch only the pool.
    pub fn write(&self, path: &Path) -> Result<()> {
        self.write_bridges(path)?;
        if !self.onion_services.is_empty() {
            Self::write_onion_services(path, &self.onion_services)?;
        }
        self.write_main(path)
    }

    /// Write only the main config file (the bridge pool is not part of it).
    /// An existing file is edited in place (only the changed values), so the
    /// comments the operator wrote in it stay.
    pub(crate) fn write_main(&self, path: &Path) -> Result<()> {
        let old = fs::read_to_string(path).ok();
        let body = persist_lock::render_update(old.as_deref(), self, "")
            .context("serialise config to Ktav")?;
        bridges_file::write_atomic(path, &body)
    }
}

#[cfg(test)]
#[path = "tests/log_filter.rs"]
mod log_filter_tests;
#[cfg(test)]
#[path = "tests/socks5_config.rs"]
mod socks5_config_tests;
#[cfg(test)]
mod tests;
