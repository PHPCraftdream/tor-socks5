//! Owns DNS networking, DoH idle expiry, statistics startup and shutdown.
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use arti_wrapper::TorTunnel;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use super::{
    listener, refresh_question, retry_listener_pair, run_networking, serve_with_saves, QueryCtx,
    MAX_DNS_CONCURRENT_QUERIES,
};
use crate::error::DnsServerError;
use crate::query_statistics::{QueryStatistics, StatisticsWorker};

type OwnedListeners = (
    Vec<Arc<UdpSocket>>,
    Vec<TcpListener>,
    Vec<String>,
    Option<tokio::sync::watch::Sender<Vec<SocketAddr>>>,
);

/// Own the production listeners, scheduler, statistics drain and cache saves.
/// The per-instance drain/observer seams expose shutdown IO, not an alternative
/// ordering implementation. Neither the tunnel factory nor these closures need Sync.
/// cancel-safe: NO — forced drop cannot await statistics or cache publication;
/// explicit cancellation stops networking, joins prefetch, then awaits the drain.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_owned_lifecycle<T, F, Drain, Drained, Stopped, Make, Save>(
    listeners: OwnedListeners,
    ctx: QueryCtx<T>,
    opening: impl Future<Output = Result<Option<(QueryStatistics, StatisticsWorker)>>>,
    prefetch_enabled: bool,
    shutdown: CancellationToken,
    drain: Drain,
    networking_stopped: Stopped,
    save: Make,
) -> Result<()>
where
    T: Fn() -> F + Send + Clone + 'static,
    F: Future<Output = Option<TorTunnel>> + Send + 'static,
    Drain: FnOnce(Option<StatisticsWorker>) -> Drained,
    Drained: Future<Output = Result<()>>,
    Stopped: FnOnce(),
    Make: FnMut() -> Save,
    Save: Future<Output = Result<(), DnsServerError>>,
{
    let (udp_sockets, tcp_listeners, retry, updates) = listeners;
    let backend = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_QUERIES));
    let connections = Arc::new(Semaphore::new(listener::MAX_TCP_CONNECTIONS));
    let pool = ctx.pool.clone();
    let refresh_ctx = ctx.clone();
    let refresh_backend = backend.clone();
    let networking = run_networking(
        udp_sockets,
        tcp_listeners,
        retry.into_iter().map(retry_listener_pair),
        updates,
        ctx,
        backend,
        connections,
    );
    serve_with_saves(
        async move {
            let mut networking = Box::pin(networking);
            let stop_prefetch = CancellationToken::new();
            let mut expiry = Box::pin(pool.expire_idle());
            let open_cancel = CancellationToken::new();
            let mut opening = Box::pin(crate::query_statistics::with_shutdown(
                open_cancel.clone(),
                opening,
            ));
            // Retain the same open future through shutdown. Late replies go
            // directly to the drain, bypassing publication and prefetch.
            let startup = tokio::select! {
                biased;
                () = shutdown.cancelled() => Err(Ok(())),
                () = &mut expiry => unreachable!("pool expiry runs until cancelled"),
                result = &mut networking => Err(result),
                opened = &mut opening => Ok(opened),
            };
            let mut worker = match startup {
                Err(result) => {
                    open_cancel.cancel();
                    drop(networking);
                    drop(expiry);
                    drop(refresh_ctx);
                    drop(pool);
                    networking_stopped();
                    let worker = opening
                        .await
                        .ok()
                        .flatten()
                        .map(|(_, worker)| worker);
                    if let Err(error) = drain(worker).await {
                        warn!(%error, "DNS statistics cleanup failed");
                    }
                    return result;
                }
                Ok(Ok(Some((handle, worker)))) => {
                    let _ = refresh_ctx.statistics.set(handle);
                    Some(worker)
                }
                Ok(Ok(None)) => None,
                Ok(Err(error)) => {
                    warn!(%error, "DNS query accounting degraded: statistics unavailable; prefetch disabled");
                    None
                }
            };
            {
                let mut scheduler_done = worker.is_none();
                let scheduler = async {
                    if stop_prefetch.is_cancelled() {
                        return Ok(());
                    }
                    if let Some(worker) = worker.as_mut() {
                        if prefetch_enabled {
                            crate::popular_prefetch::run(
                                worker,
                                move |question| {
                                    refresh_question(
                                        refresh_ctx.clone(),
                                        question,
                                        refresh_backend.clone(),
                                    )
                                },
                                stop_prefetch.clone(),
                            )
                            .await
                        } else {
                            crate::popular_prefetch::maintain(worker, stop_prefetch.clone())
                                .await
                        }
                    } else {
                        std::future::pending::<Result<()>>().await
                    }
                };
                let mut scheduler = Box::pin(scheduler);
                let result = loop {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => break Ok(()),
                        () = &mut expiry => unreachable!("pool expiry runs until cancelled"),
                        result = &mut networking => break result,
                        result = &mut scheduler, if !scheduler_done => {
                            scheduler_done = true;
                            if let Err(error) = result {
                                warn!(%error, "DNS statistics/prefetch worker degraded; foreground continues");
                            }
                        }
                    }
                };
                // Stop every producer before closing/draining the accepted statistics.
                drop(networking);
                networking_stopped();
                stop_prefetch.cancel();
                if !scheduler_done {
                    if let Err(error) = scheduler.as_mut().await {
                        warn!(%error, "DNS prefetch failed during cancellation");
                    }
                }
                drop(scheduler);
                drop(expiry);
                drop(pool);
                if let Err(error) = drain(worker.take()).await {
                    warn!(%error, "DNS accounting degraded: final statistics drain/publication failed");
                }
                result
            }
        },
        save,
        // The lifecycle above owns cancellation and must drain before final save.
        CancellationToken::new(),
    )
    .await
}
