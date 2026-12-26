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
    run_with_client_access_inner(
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
    )
    .await
}
