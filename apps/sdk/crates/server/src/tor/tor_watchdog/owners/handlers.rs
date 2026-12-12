use super::*;
use anyhow::bail;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::task::JoinSet;
use tracing::{debug, error};

static RETAINED_HANDLERS: std::sync::Mutex<Option<Arc<HandlerTasks>>> = std::sync::Mutex::new(None);

/// Emits the final per-connection warning. The caller must classify with
/// `classify_conn_failure` and call `conn_health.record_failure` *before*
/// invoking this — the counter-before-warning order is preserved from the
/// original code. `accepted_at` is the `Instant` captured at accept: every
/// final record carries `elapsed` since accept (permit wait included),
/// including handshake/connect failures. Relay failures (and established-but-
/// not-relaying failures) also carry sanitized final metadata (byte counts/
/// close attribution, no addresses or raw error text) as a downcastable
/// `anyhow` context (`RelayFinalMeta`); its `handler_elapsed` is measured
/// from handler entry. Final records carry no raw error text or cause chain
/// in any branch — only the sanitized fields (plus the io error's `kind`,
/// never its message) for relay failures, and only stage/kind/elapsed for
/// non-relay failures.
fn log_connection_error(
    conn_id: u64,
    peer: std::net::SocketAddr,
    accepted_at: std::time::Instant,
    error: &anyhow::Error,
    stage: tor_socks5_runtime::conn_health::ConnStage,
    kind: tor_socks5_runtime::conn_health::ConnErrorKind,
) {
    if let Some(meta) = error.downcast_ref::<RelayFinalMeta>() {
        warn!(
            conn_id,
            %peer,
            stage = ?stage,
            kind = ?kind,
            elapsed = ?accepted_at.elapsed(),
            // From handler entry, not relay start and not accept — see
            // `RelayFinalMeta`.
            handler_elapsed = ?meta.elapsed,
            bytes_client_to_remote = meta.bytes_client_to_remote,
            bytes_remote_to_client = meta.bytes_remote_to_client,
            first_closing_party = meta.first_closing_party,
            io_error_side = meta.io_error_side,
            // The SDK wraps its io errors, so look through the whole chain.
            io_kind = ?error
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                .map(|e| e.kind()),
            "connection finished with error"
        );
    } else {
        // No raw error text or cause chain in the final record; the caller
        // classifies the failure into `stage`/`kind` and the structured
        // fields below are the only diagnostic content emitted.
        warn!(
            conn_id,
            %peer,
            stage = ?stage,
            kind = ?kind,
            elapsed = ?accepted_at.elapsed(),
            "connection finished with error"
        );
    }
}

const HANDLER_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(super) struct ConnectionTracking {
    pub(super) conn_health: ConnHealthCounters,
    pub(super) next_conn_id: Arc<AtomicU64>,
}

pub(super) struct HandlerTasks {
    closed: AtomicBool,
    tasks: tokio::sync::Mutex<JoinSet<()>>,
}

impl HandlerTasks {
    pub(super) fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            tasks: tokio::sync::Mutex::new(JoinSet::new()),
        }
    }

    fn report(result: std::result::Result<(), tokio::task::JoinError>) {
        if let Err(error) = result {
            if !error.is_cancelled() {
                warn!(%error, "connection task failed");
            }
        }
    }

    pub(super) async fn reap(&self) {
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.try_join_next() {
            Self::report(result);
        }
    }

    async fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        #[cfg(test)]
        {
            // Measure the actual JoinSet payload to keep handler futures boxed.
            let size = std::mem::size_of_val(&task);
            assert!(
                size <= 16 * 1024,
                "supervised handler task payload is {size} bytes; expected at most 16384"
            );
        }
        let mut tasks = self.tasks.lock().await;
        while let Some(result) = tasks.try_join_next() {
            Self::report(result);
        }
        // Concurrency is bounded by the connection-permit semaphore
        // (`MAX_CONCURRENT_CONNECTIONS` permits); the JoinSet only holds tasks
        // whose permit was already released, so it must never reject.
        if self.closed.load(Ordering::Acquire) {
            warn!("connection admission closed");
            return;
        }
        tasks.spawn(task);
    }

    pub(super) fn begin_shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut tasks) = self.tasks.try_lock() {
            tasks.abort_all();
        }
    }

    pub(super) fn retain(self: &Arc<Self>) -> Result<()> {
        let mut retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?;
        if retained.is_some() {
            bail!("previous handlers are still held");
        }
        *retained = Some(self.clone());
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn retained() -> Option<Arc<Self>> {
        RETAINED_HANDLERS.lock().unwrap().clone()
    }

    pub(super) async fn recover() -> Result<()> {
        let retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?
            .clone();
        if let Some(tasks) = retained {
            tasks.shutdown().await?;
        }
        Ok(())
    }

    pub(super) async fn shutdown(&self) -> Result<()> {
        self.begin_shutdown();
        let deadline = tokio::time::Instant::now() + HANDLER_JOIN_TIMEOUT;
        tokio::time::timeout_at(deadline, async {
            let mut tasks = self.tasks.lock().await;
            tasks.abort_all();
            while let Some(result) = tasks.join_next().await {
                Self::report(result);
            }
        })
        .await
        .map_err(|_| anyhow!("handler shutdown timed out"))?;
        let mut retained = RETAINED_HANDLERS
            .lock()
            .map_err(|_| anyhow!("handler storage is corrupted"))?;
        if retained
            .as_ref()
            .is_some_and(|tasks| std::ptr::eq(tasks.as_ref(), self))
        {
            *retained = None;
        }
        Ok(())
    }

    /// Accept connections on `listener` forever, spawning one task per
    /// connection. Accept errors are logged and retried with a backoff, so the
    /// loop only ends by being dropped (shutdown).
    ///
    /// `next_conn_id` is the shared, monotonic per-connection identifier for
    /// log correlation — shared across every listener's accept loop, since
    /// per-loop counters would hand out colliding conn_ids once several
    /// listeners are bound. Wraps only after 2^64 connections — never, in
    /// practice.
    pub(super) fn accept_loop_tracked(
        self: Arc<Self>,
        listener: TcpListener,
        egress: Egress,
        auth: Option<Arc<AuthState>>,
        permits: Arc<tokio::sync::Semaphore>,
        tracking: ConnectionTracking,
        security: SecurityConfig,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        // Keep the handler-heavy accept-loop state off the FuturesUnordered owner stack.
        Box::pin(async move {
            let ConnectionTracking {
                conn_health,
                next_conn_id,
            } = tracking;
            loop {
                let (client, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        error!(?e, "accept failed; retrying in {ACCEPT_ERROR_BACKOFF:?}");
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                // Глобальный ingress-ACL: deny до permit/spawn — drop без ответных байт.
                if !security.client_access.allowed_clients.allows(peer.ip()) {
                    debug!(%peer, "client rejected by security.client_access.allowed_clients");
                    drop(client);
                    continue;
                }
                let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
                // Captured at accept so every final error record below can
                // report the connection elapsed duration, even when the
                // failure happens before Tor/upstream is established.
                let accepted_at = std::time::Instant::now();
                let egress = egress.clone();
                let auth = auth.clone();
                let conn_health = conn_health.clone();
                let permit = permits
                    .clone()
                    .acquire_owned()
                    .await
                    .expect("semaphore not closed");
                self.spawn(async move {
                    debug!(conn_id, %peer, "new connection");
                    // RAII gauge: moved into the task so `pending` is decremented
                    // wherever the task ends — error, success, or panic.
                    let pending_guard = conn_health.record_started();
                    // Defer handler-future construction to the supervised worker task.
                    if let Err(e) = Box::pin(handle_client(
                        client,
                        egress,
                        auth,
                        conn_health.clone(),
                        security.block_onion,
                        conn_id,
                    ))
                    .await
                    {
                        // Counter update strictly before the final warning,
                        // preserving the original record ordering.
                        let (stage, kind) = classify_conn_failure(&e);
                        conn_health.record_failure(stage, kind);
                        log_connection_error(conn_id, peer, accepted_at, &e, stage, kind);
                    }
                    drop(permit);
                    drop(pending_guard);
                })
                .await;
            }
        })
    }
}

#[cfg(test)]
pub(super) async fn accept_loop(
    listener: TcpListener,
    egress: Egress,
    auth: Option<Arc<AuthState>>,
    permits: Arc<tokio::sync::Semaphore>,
    conn_health: ConnHealthCounters,
    next_conn_id: Arc<AtomicU64>,
    security: SecurityConfig,
) {
    Arc::new(HandlerTasks::new())
        .accept_loop_tracked(
            listener,
            egress,
            auth,
            permits,
            ConnectionTracking {
                conn_health,
                next_conn_id,
            },
            security,
        )
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accept_loop_future_is_small_and_dropping_it_releases_listener() {
        fn assert_send<T: Send>(_: &T) {}

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let future = Arc::new(HandlerTasks::new()).accept_loop_tracked(
            listener,
            Egress::Upstream(Arc::new(upstream::Upstream::new(
                "127.0.0.1:0".to_owned(),
                None,
            ))),
            None,
            Arc::new(tokio::sync::Semaphore::new(1)),
            ConnectionTracking {
                conn_health: ConnHealthCounters::default(),
                next_conn_id: Arc::new(AtomicU64::new(1)),
            },
            Default::default(),
        );

        assert_send(&future);
        let future_size = std::mem::size_of_val(&future);
        // FuturesUnordered stores this ownership handle inline, not accept-loop state.
        assert!(
            future_size <= 2 * std::mem::size_of::<usize>(),
            "accept-loop future is {future_size} bytes; expected at most two machine words"
        );
        drop(future);
        drop(TcpListener::bind(address).await.unwrap());
    }

    #[tokio::test]
    async fn accept_loop_in_futures_unordered_supervises_handler_and_releases_resources() {
        use futures::StreamExt;
        use tokio::io::AsyncReadExt;

        tokio::time::timeout(Duration::from_secs(5), async {
            let handlers = Arc::new(HandlerTasks::new());
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            let conn_health = ConnHealthCounters::default();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut accept_loops = futures::stream::FuturesUnordered::new();
            accept_loops.push(handlers.clone().accept_loop_tracked(
                listener,
                Egress::Upstream(Arc::new(upstream::Upstream::new(
                    "127.0.0.1:0".to_owned(),
                    None,
                ))),
                None,
                permits.clone(),
                ConnectionTracking {
                    conn_health: conn_health.clone(),
                    next_conn_id: Arc::new(AtomicU64::new(1)),
                },
                Default::default(),
            ));

            let mut client = TcpStream::connect(address).await.unwrap();
            // Greeting sync only; without CONNECT, this test cannot reach egress or DNS.
            let greeting = tokio::select! {
                result = accept_loops.next() => {
                    panic!("accept loop exited unexpectedly: {result:?}");
                }
                result = async {
                    client.write_all(&[5, 1, 0]).await?;
                    let mut reply = [0; 2];
                    client.read_exact(&mut reply).await?;
                    Ok::<_, std::io::Error>(reply)
                } => result.unwrap(),
            };
            assert_eq!(greeting, [5, 0]);
            assert_eq!(handlers.tasks.lock().await.len(), 1);
            assert_eq!(permits.available_permits(), 0);
            assert_eq!(conn_health.snapshot_and_reset().pending, 1);

            drop(accept_loops);
            handlers.shutdown().await.unwrap();
            assert_eq!(permits.available_permits(), 1);
            assert_eq!(conn_health.snapshot_and_reset().pending, 0);
            let mut byte = [0; 1];
            assert_eq!(client.read(&mut byte).await.unwrap(), 0);
            drop(client);
            drop(TcpListener::bind(address).await.unwrap());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_aborts_handler_releases_permit_and_rejects_late_spawn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let handlers = HandlerTasks::new();
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = permits.clone().acquire_owned().await.unwrap();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
            handlers
                .spawn(async move {
                    let _permit = permit;
                    let _ = started_tx.send(());
                    let _ = release_rx.await;
                })
                .await;
            started_rx.await.unwrap();
            assert_eq!(permits.available_permits(), 0);
            handlers.shutdown().await.unwrap();
            assert_eq!(permits.available_permits(), 1);
            let (late_tx, late_rx) = tokio::sync::oneshot::channel();
            handlers
                .spawn(async move {
                    let _ = late_tx.send(());
                })
                .await;
            assert!(late_rx.await.is_err());
        })
        .await
        .unwrap();
    }

    /// A permit released while its handler task still sits in the JoinSet must
    /// not make the next connection fail admission: the waiting client has to
    /// be served (SOCKS greeting) once the slot frees, never closed silently.
    #[tokio::test]
    async fn a_freed_slot_serves_a_connection_that_waited_out_the_saturation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(10), async {
            let handlers = Arc::new(HandlerTasks::new());
            let permits = Arc::new(tokio::sync::Semaphore::new(1));
            // An upstream that completes the TCP connect (listener backlog) but
            // never answers the SOCKS handshake: the first handler hangs, holding
            // the only permit.
            let hang = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hang_addr = hang.local_addr().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            // Drive the accept loop in the background: a `FuturesUnordered`
            // only progresses while polled.
            let mut accept_loops = futures::stream::FuturesUnordered::new();
            accept_loops.push(handlers.clone().accept_loop_tracked(
                listener,
                Egress::Upstream(Arc::new(upstream::Upstream::new(
                    hang_addr.to_string(),
                    None,
                ))),
                None,
                permits.clone(),
                ConnectionTracking {
                    conn_health: ConnHealthCounters::default(),
                    next_conn_id: Arc::new(AtomicU64::new(1)),
                },
                Default::default(),
            ));
            let driver = tokio::spawn(async move {
                use futures::StreamExt;
                while accept_loops.next().await.is_some() {}
            });
            // First client: greeting + CONNECT; its handler hangs in the upstream.
            let mut first = TcpStream::connect(address).await.unwrap();
            first.write_all(&[5, 1, 0]).await.unwrap();
            let mut greeting = [0u8; 2];
            first.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 0]);
            first
                .write_all(&[
                    5, 1, 0, 3, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
                    b'm', 0x01, 0xbb,
                ])
                .await
                .unwrap();
            while permits.available_permits() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // Take over the upstream socket the handler connected to, so its
            // reset can end the hung handshake later.
            let (hang_conn, _) = hang.accept().await.unwrap();
            assert_eq!(handlers.tasks.lock().await.len(), 1);
            // Second client arrives while saturated: its greeting must NOT be
            // answered yet (the accept loop is parked in permit acquisition).
            let mut second = TcpStream::connect(address).await.unwrap();
            second.write_all(&[5, 1, 0]).await.unwrap();
            let mut probe = [0u8; 1];
            assert!(tokio::time::timeout(
                Duration::from_millis(200),
                second.read_exact(&mut probe)
            )
            .await
            .is_err());
            // Free the slot: closing the client alone is not enough because
            // the handler is parked on the upstream read — resetting the
            // upstream socket makes the handler finish and release its
            // permit; the waiting connection must then be served and get a
            // SOCKS greeting reply (the old code closed it silently instead).
            drop(first);
            drop(hang_conn);
            drop(hang);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while permits.available_permits() != 1 {
                if tokio::time::Instant::now() > deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let reply = tokio::time::timeout(Duration::from_secs(5), async {
                let mut reply = [0u8; 2];
                second.read_exact(&mut reply).await.unwrap();
                reply
            })
            .await
            .unwrap();
            assert_eq!(reply, [5, 0]);
            driver.abort();
            handlers.shutdown().await.unwrap();
            drop(second);
        })
        .await
        .unwrap();
    }

    #[test]
    fn final_connection_error_record_includes_relay_final_meta() {
        use std::io::Write;
        use std::sync::Mutex;

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        // Same construction the relay error-return path in `server.rs` performs.
        // The cause text is a stand-in for private detail that must never reach
        // the final record.
        let io_err =
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "private-error-marker");
        let meta = RelayFinalMeta {
            elapsed: Duration::from_millis(34),
            bytes_client_to_remote: 19,
            bytes_remote_to_client: 23,
            first_closing_party: "tor",
            io_error_side: "tor",
        };
        let error = anyhow::Error::new(io_err)
            .context(meta)
            .context(STAGE_RELAY);

        tracing::subscriber::with_default(subscriber, || {
            // Same order as the caller: classify first, then emit the final
            // warning via the actual log emitter (the caller records the
            // counter in between — see `accept_loop_tracked`).
            let (stage, kind) = classify_conn_failure(&error);
            log_connection_error(
                21,
                "127.0.0.1:0".parse().unwrap(),
                std::time::Instant::now(),
                &error,
                stage,
                kind,
            );
            assert_eq!(stage, ConnStage::Relay);
            assert_eq!(kind, ConnErrorKind::Relay);
        });

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 1, "{logs}");
        let line = lines[0];
        // This is the actual last per-connection error record.
        assert!(line.contains("connection finished with error"), "{line}");
        assert!(line.contains("conn_id=21"), "{line}");
        // Loopback peer is recorded instead of any public test-network literal.
        assert!(line.contains("peer=127.0.0.1:0"), "{line}");
        assert!(line.contains("handler_elapsed=34ms"), "{line}");
        assert!(line.contains("bytes_client_to_remote=19"), "{line}");
        assert!(line.contains("bytes_remote_to_client=23"), "{line}");
        assert!(line.contains("first_closing_party=\"tor\""), "{line}");
        assert!(line.contains("io_error_side=\"tor\""), "{line}");
        // Classification fields are preserved.
        assert!(line.contains("stage=Relay"), "{line}");
        assert!(line.contains("kind=Relay"), "{line}");
        // Only the sanitized io error kind is present — no error-text field,
        // no cause chain, no private detail.
        assert!(line.contains("io_kind=Some(ConnectionReset)"), "{line}");
        assert!(!line.contains("private-error-marker"), "{line}");
        assert!(!line.contains("error="), "{line}");
    }

    /// A handshake-stage failure (no relay, no final metadata) must still
    /// produce a final `connection finished with error` record that carries
    /// the connection elapsed duration, stage and kind — and must never
    /// leak the raw error text or cause chain into the record.
    #[test]
    fn non_relay_final_record_includes_accept_elapsed() {
        use std::io::Write;
        use std::sync::Mutex;

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);
        impl Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        // A plain handshake-stage error: no RelayFinalMeta in the chain.
        let error = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "client hung up mid-greeting private-error-marker-nonrelay-9f3a",
        ))
        .context(STAGE_HANDSHAKE);
        let accepted_at = std::time::Instant::now();

        tracing::subscriber::with_default(subscriber, || {
            let (stage, kind) = classify_conn_failure(&error);
            log_connection_error(
                22,
                "127.0.0.1:0".parse().unwrap(),
                accepted_at,
                &error,
                stage,
                kind,
            );
            assert_eq!(stage, ConnStage::Handshake);
        });

        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = logs.lines().collect();
        assert_eq!(lines.len(), 1, "{logs}");
        let line = lines[0];
        assert!(line.contains("connection finished with error"), "{line}");
        assert!(line.contains("conn_id=22"), "{line}");
        // Every final record carries the connection elapsed duration —
        // including handshake failures that never reached the relay.
        assert!(line.contains("elapsed="), "{line}");
        assert!(line.contains("stage=Handshake"), "{line}");
        assert!(line.contains("kind="), "{line}");
        // The unique private marker from the io error's message must not
        // appear anywhere in the final record, and there must be no
        // `error=` field at all (no raw text, no cause chain).
        assert!(
            !line.contains("private-error-marker-nonrelay-9f3a"),
            "{line}"
        );
        assert!(!line.contains("error="), "{line}");
    }
}
