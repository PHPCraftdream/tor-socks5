//! `dns_server.*` section: the optional local DNS listener for client
//! queries and its history/prefetch switches.

use serde::{Deserialize, Serialize};

use crate::listen_addresses;
use crate::ClientAccessConfig;

/// Optional local DNS listener for **client** queries. Do not confuse this
/// with [`crate::DnsConfig`] (`dns.*`): that section is the name-resolution
/// policy used by BRIDGE reachability probes, which resolve bridge hostnames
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
    /// Persist DNS query history. Default `true` for compatibility. When
    /// disabled, query history is not persisted and prefetch is also disabled.
    pub history_enabled: bool,
    /// Prefetch DNS answers. Default `true` for compatibility; this has no
    /// effect on history collection or maintenance when history remains enabled.
    pub prefetch_enabled: bool,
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
    /// deduplication and expanded-list serialization follow
    /// [`crate::Config::listen`]. Default `127.0.0.1:15353` — deliberately
    /// not 53, a privileged port that needs root/administrator to bind.
    #[serde(deserialize_with = "listen_addresses")]
    pub listen: Vec<String>,
    /// When `true`, the built-in DoH provider list is dropped from the pool
    /// entirely and only [`Self::custom_doh_providers`] remains — the escape
    /// hatch for an operator who wants full control over which resolvers
    /// see their queries. Default `false`.
    pub disable_builtin_providers: bool,
    /// User-added DoH providers merged after the built-ins (the only pool
    /// when [`Self::disable_builtin_providers`] is set). Default empty.
    pub custom_doh_providers: Vec<crate::DohProviderConfig>,
    /// Per-hostname exceptions to the default DoH-over-Tor resolution.
    /// Entries are checked in list order against each queried hostname; the
    /// first matching pattern wins, and a host matching no pattern falls
    /// through to the default DoH-over-Tor pool. Default empty — the
    /// security posture ("queries leave the machine only inside the Tor
    /// tunnel") is unchanged unless an operator explicitly opts a host in.
    pub overrides: Vec<crate::DnsOverrideConfig>,
    /// Какие IP-адреса клиентов могут опрашивать локальный DNS-слушатель.
    /// Ключ Ktav `dns_server.client_access.allowed_clients`: одна скалярная
    /// строка в грамматике [`AllowedClients`](crate::AllowedClients). По
    /// умолчанию `*` (разрешить всё). Экземпляр независим от
    /// `security.client_access`: слушатели ограничиваются раздельно и могут
    /// пускать разных клиентов.
    pub client_access: ClientAccessConfig,
}

impl Default for DnsServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            history_enabled: true,
            prefetch_enabled: true,
            listen: vec!["127.0.0.1:15353".to_owned()],
            disable_builtin_providers: false,
            custom_doh_providers: Vec::new(),
            overrides: Vec::new(),
            client_access: ClientAccessConfig::default(),
        }
    }
}
