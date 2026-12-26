use super::*;

/// Runtime privacy controls for DNS query history and automatic refreshes.
/// Both features remain enabled by default for backwards compatibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsOptions {
    /// Persist query history and publish popularity snapshots.
    pub history_enabled: bool,
    /// Refresh popular answers; effective only when `history_enabled` is true.
    pub prefetch_enabled: bool,
}

impl Default for DnsOptions {
    fn default() -> Self {
        Self {
            history_enabled: true,
            prefetch_enabled: true,
        }
    }
}

/// Run DNS with the listener-updates channel and default privacy options:
/// main's `run_with_listener_updates` signature. The updates sender closes
/// when networking stops.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_listener_updates<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
    client_access: AllowedClients,
    ready: Option<tokio::sync::oneshot::Sender<Result<Vec<SocketAddr>>>>,
    updates: Option<tokio::sync::watch::Sender<Vec<SocketAddr>>>,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    run_with_listener_updates_and_options(
        listen,
        tunnel,
        cache,
        providers,
        overrides,
        cache_path,
        shutdown,
        client_access,
        DnsOptions::default(),
        ready,
        updates,
    )
    .await
}

/// Run DNS with explicit runtime privacy settings and optional readiness reporting.
/// `ready: None` is the no-ready form; `Some(sender)` reports bound endpoints.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_client_access_and_options<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
    client_access: AllowedClients,
    options: DnsOptions,
    ready: Option<tokio::sync::oneshot::Sender<Result<Vec<SocketAddr>>>>,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    run_with_listener_updates_and_options(
        listen,
        tunnel,
        cache,
        providers,
        overrides,
        cache_path,
        shutdown,
        client_access,
        options,
        ready,
        None,
    )
    .await
}

/// То же, что [`run`], но с независимой DNS client ACL: политика передаётся
/// последним параметром `client_access` и применяется к UDP и TCP слушателям
/// по реальному source-адресу пира. Публичная сигнатура `run` не меняется.
// 8 аргументов — сознательно: совместимость старой сигнатуры `run` не ломаем,
// opts-структуру не вводим; clippy::too_many_arguments заглушен точечно.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_client_access<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
    client_access: AllowedClients,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    run_with_listener_updates(
        listen,
        tunnel,
        cache,
        providers,
        overrides,
        cache_path,
        shutdown,
        client_access,
        None,
        None,
    )
    .await
}

/// Like [`run_with_client_access`], but reports readiness after the initial
/// UDP/TCP listener pairs bind. Success contains actual socket addresses; on
/// bind failure this future returns the same error sent through `ready`.
#[allow(clippy::too_many_arguments)]
pub async fn run_with_client_access_and_ready<T, F>(
    listen: &[String],
    tunnel: T,
    cache: Arc<DnsCache>,
    providers: Vec<DohProvider>,
    overrides: Vec<DnsOverride>,
    cache_path: PathBuf,
    shutdown: CancellationToken,
    client_access: AllowedClients,
    ready: tokio::sync::oneshot::Sender<Result<Vec<SocketAddr>>>,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
{
    run_with_listener_updates(
        listen,
        tunnel,
        cache,
        providers,
        overrides,
        cache_path,
        shutdown,
        client_access,
        Some(ready),
        None,
    )
    .await
}
