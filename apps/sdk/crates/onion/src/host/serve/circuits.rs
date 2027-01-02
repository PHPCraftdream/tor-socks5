//! Accepted-circuit handling: serve rendezvous requests behind an accept
//! gate, bound concurrent client circuits, evict the longest-idle circuit
//! under pressure, and forward each stream request (connect-before-accept).

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::{Stream, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use tokio_util::sync::CancellationToken;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::{RendRequest, RunningOnionService, StreamRequest};
use tor_proto::stream::IncomingStreamRequest;
use tracing::{debug, trace, warn, Instrument as _};

use super::{MAX_CONCURRENT_STREAMS, MAX_TOTAL_CONCURRENT_STREAMS};
use crate::host::forward::forward;
use crate::host::status::{error_chain, secs_since};
use crate::host::GroupActivity;

/// Max simultaneous rendezvous handshakes (rend.accept()) per service.
const MAX_CONCURRENT_RENDEZVOUS_HANDSHAKES: usize = 16;
/// Maximum accepted client circuits retained by one service.
pub(super) const MAX_CONCURRENT_CIRCUITS: usize = 128;
/// Per-circuit open-stream cap configured in arti.
pub(super) const MAX_CONCURRENT_STREAMS_PER_CIRCUIT: u32 = 16;
/// Lower bound on any single service's fair share of the process-wide stream budget.
const MIN_PER_SERVICE_STREAM_SHARE: usize = 32;
/// Idle time allowed while an accepted circuit has no active forwarding.
pub(super) const CIRCUIT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Deadline for connecting to a service target.
const TARGET_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Deadline for acquiring per-service and global stream permits.
const STREAM_PERMIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Virtual-port → local target map for one service (e.g. `80 → 127.0.0.1:8080`).
pub(crate) type PortMap = Arc<HashMap<u16, String>>;

/// The stream-request stream of one accepted rendezvous (one client
/// circuit). `rend.accept()` returns an opaque type, so the channel boxes it.
type BoxedStreamRequests = std::pin::Pin<Box<dyn Stream<Item = StreamRequest> + Send>>;

/// Each service's fair share of the process-wide stream budget: the
/// per-service cap or the global budget divided evenly, never below
/// [`MIN_PER_SERVICE_STREAM_SHARE`].
pub(crate) fn per_service_stream_cap(enabled_services: usize) -> usize {
    let share =
        (MAX_TOTAL_CONCURRENT_STREAMS / enabled_services.max(1)).max(MIN_PER_SERVICE_STREAM_SHARE);
    MAX_CONCURRENT_STREAMS.min(share)
}

/// Build the port map for a service from its config entries.
pub(crate) fn port_map(ports: &[proxy_config::OnionServicePort]) -> PortMap {
    Arc::new(
        ports
            .iter()
            .map(|port| (port.onion_port, port.target.clone()))
            .collect(),
    )
}

/// Whether a configured host is a non-loopback IP literal or a hostname.
/// Such targets are valid, but may resolve away from this machine's loopback.
pub(super) fn target_needs_warning(target: &str) -> bool {
    let Some((host, _port)) = target.rsplit_once(':') else {
        return true;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    match host.parse::<IpAddr>() {
        Ok(address) => !address.is_loopback(),
        Err(_) => true,
    }
}

/// Which local target, if any, answers a stream request for `port`; `None`
/// also covers non-BEGIN requests (BEGIN_DIR / RESOLVE) — rejected too.
pub(super) fn target_for_port(map: &HashMap<u16, String>, port: Option<u16>) -> Option<&str> {
    let port = port?;
    map.get(&port).map(String::as_str)
}

/// The virtual port a stream request asks for; `None` for non-BEGIN. Only
/// BEGIN is served, matching other onion service implementations.
fn requested_port(request: &IncomingStreamRequest) -> Option<u16> {
    match request {
        IncomingStreamRequest::Begin(begin) => Some(begin.port()),
        _ => None,
    }
}

/// END reason used for every rejection: DONE, "connection closed" semantics,
/// exactly what C Tor's onion services send.
fn end_done() -> End {
    End::new_with_reason(EndReason::DONE)
}

/// Gate on the rendezvous-handshake phase (cloning shares the semaphore):
/// at most [`MAX_CONCURRENT_RENDEZVOUS_HANDSHAKES`] in flight, held only
/// while `rend.accept()` runs.
#[derive(Clone)]
pub(super) struct AcceptGate(Arc<Semaphore>);

impl AcceptGate {
    pub(super) fn new(permits: usize) -> Self {
        Self(Arc::new(Semaphore::new(permits)))
    }

    /// Free capacity right now (used to keep rendezvous requests buffered in
    /// the source stream instead of spawning a waiting task).
    pub(super) fn available_permits(&self) -> usize {
        self.0.available_permits()
    }

    /// Take a handshake slot, or `None` when the token fired while waiting.
    pub(super) async fn acquire(&self, token: &CancellationToken) -> Option<OwnedSemaphorePermit> {
        tokio::select! {
            biased;
            () = token.cancelled() => None,
            permit = self.0.clone().acquire_owned() => permit.ok(),
        }
    }
}

/// Keep configured strings intact: DNS is resolved by `TcpStream::connect`
/// for each request, inside the single target-connect timeout.
pub(super) fn resolve_targets(ports: &HashMap<u16, String>) -> Arc<HashMap<u16, String>> {
    Arc::new(ports.clone())
}

fn reap(result: Option<Result<(), tokio::task::JoinError>>, message: &'static str) {
    if let Some(Err(error)) = result {
        if !error.is_cancelled() {
            warn!(%error, message);
        }
    }
}

/// Top-level serving task for one launched service: runs until the rendezvous
/// stream ends or the token fires. Handshakes run behind an [`AcceptGate`];
/// each accepted circuit gets its own long-lived task.
pub(crate) async fn serve_service(
    _service: Arc<RunningOnionService>,
    rend_requests: impl Stream<Item = RendRequest> + Unpin,
    ports: PortMap,
    semaphore: Arc<Semaphore>,
    global: Arc<Semaphore>,
    token: CancellationToken,
    activity: Option<GroupActivity>,
) {
    let mut rend_requests = rend_requests;
    for (port, target) in ports.iter() {
        if target_needs_warning(target) {
            // Logged once per service; deliberately NOT recorded in the
            // connection-failure rate limiter, so the first target-connect
            // failure still warns at full level.
            warn!(%port, %target, "onion service target is not a loopback IP; forwarding may reach a remote host");
        }
    }
    let targets = resolve_targets(&ports);
    let children_token = token.child_token();
    let accept_gate = AcceptGate::new(MAX_CONCURRENT_RENDEZVOUS_HANDSHAKES);
    let mut handshakes = tokio::task::JoinSet::new();
    let warning = Arc::new(std::sync::Mutex::new(None));
    let (accepted_tx, mut accepted_rx) =
        mpsc::channel::<BoxedStreamRequests>(MAX_CONCURRENT_RENDEZVOUS_HANDSHAKES);

    let servicing = serve_accepted_circuits(
        &mut accepted_rx,
        MAX_CONCURRENT_CIRCUITS,
        &children_token,
        |requests, evict_token, circuit_activity| {
            serve_stream_requests(
                requests,
                targets.clone(),
                semaphore.clone(),
                global.clone(),
                warning.clone(),
                evict_token,
                circuit_activity,
                activity.clone(),
            )
            .in_current_span()
        },
    );

    let rendezvous = async {
        loop {
            tokio::select! {
                biased;
                () = token.cancelled() => break,
                result = handshakes.join_next(), if !handshakes.is_empty() => {
                    reap(result, "onion service rendezvous handshake task failed");
                    continue;
                }
                rend = rend_requests.next(), if accept_gate.available_permits() > 0 && handshakes.len() < MAX_CONCURRENT_RENDEZVOUS_HANDSHAKES => match rend {
                    Some(rend) => {
                        let gate = accept_gate.clone();
                        let token = children_token.clone();
                        let accepted_tx = accepted_tx.clone();
                        let activity = activity.clone();
                        handshakes.spawn(
                            async move {
                                let Some(permit) = gate.acquire(&token).await else { return };
                                let began = tokio::time::Instant::now();
                                let accepted = tokio::select! {
                                    biased;
                                    () = token.cancelled() => return,
                                    accepted = rend.accept() => accepted,
                                };
                                // The slot is held only for the handshake itself.
                                drop(permit);
                                match accepted {
                                    Ok(requests) => {
                                        debug!(
                                            handshake_s = secs_since(began),
                                            "onion service: rendezvous handshake completed"
                                        );
                                        // A closed channel means the supervisor is
                                        // shutting down.
                                        if let Some(activity) = &activity {
                                            activity.record();
                                        }
                                        let _ = accepted_tx.send(Box::pin(requests)).await;
                                    }
                                    Err(error) => {
                                        warn!(
                                            error = %error_chain(&error),
                                            handshake_s = secs_since(began),
                                            "onion service: failed to complete rendezvous handshake"
                                        );
                                    }
                                }
                            }
                            .in_current_span(),
                        );
                    }
                    None => {
                        debug!("onion service rendezvous stream ended");
                        break;
                    }
                },
            }
        }
        drop(accepted_tx);
        children_token.cancel();
        handshakes.shutdown().await;
    };

    tokio::join!(servicing, rendezvous);
    children_token.cancel();
    handshakes.shutdown().await;
}

/// Per-circuit activity state: in-flight requests, last idle instant, and
/// whether the circuit has been evicted (which refuses any new request).
struct CircuitState {
    active: usize,
    last_idle: tokio::time::Instant,
    evicted: bool,
}

#[cfg(test)]
type TestHook = Box<dyn FnOnce() + Send>;

/// Activity state of one accepted circuit. Starting a request and evicting
/// the circuit are mutually exclusive under the same mutex, so an eviction
/// can never cut a circuit that has just accepted a request.
#[derive(Clone)]
pub(super) struct CircuitActivity {
    state: Arc<std::sync::Mutex<CircuitState>>,
    changed: watch::Sender<()>,
    idle_notify: Arc<tokio::sync::Notify>,
    /// Test seam between the two reads of [`wait_for_idle`].
    #[cfg(test)]
    between_reads: Arc<std::sync::Mutex<Option<TestHook>>>,
}

impl CircuitActivity {
    pub(super) fn new(idle_notify: Arc<tokio::sync::Notify>) -> Self {
        let (changed, _) = watch::channel(());
        Self {
            state: Arc::new(std::sync::Mutex::new(CircuitState {
                active: 0,
                last_idle: tokio::time::Instant::now(),
                evicted: false,
            })),
            changed,
            idle_notify,
            #[cfg(test)]
            between_reads: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(super) fn set_between_reads(&self, hook: impl FnOnce() + Send + 'static) {
        *self.between_reads.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    #[cfg(test)]
    fn run_between_reads(&self) {
        let hook = self
            .between_reads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(super) fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub(super) fn state_snapshot(&self) -> (usize, tokio::time::Instant, bool) {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (s.active, s.last_idle, s.evicted)
    }

    pub(super) fn try_start_request(&self) -> Option<CircuitActivityGuard> {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.evicted {
                return None;
            }
            s.active += 1;
        }
        let _ = self.changed.send(());
        Some(CircuitActivityGuard {
            activity: self.clone(),
        })
    }

    pub(super) fn try_evict(&self) -> bool {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if s.evicted || s.active > 0 {
                return false;
            }
            s.evicted = true;
        }
        let _ = self.changed.send(());
        true
    }
}

/// Keeps one circuit marked active until dropped; the last guard dropped
/// marks the circuit idle and wakes any waiter looking for an idle slot.
pub(super) struct CircuitActivityGuard {
    activity: CircuitActivity,
}

impl Drop for CircuitActivityGuard {
    fn drop(&mut self) {
        let mut became_idle = false;
        {
            let mut s = self
                .activity
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            s.active -= 1;
            if s.active == 0 && !s.evicted {
                s.last_idle = tokio::time::Instant::now();
                became_idle = true;
            }
        }
        let _ = self.activity.changed.send(());
        if became_idle {
            self.activity.idle_notify.notify_one();
        }
    }
}

pub(super) async fn wait_for_idle(activity: CircuitActivity) {
    let mut changed = activity.subscribe();
    loop {
        // Mark the version first: a change after this wakes `changed()`.
        let _ = changed.borrow_and_update();
        #[cfg(test)]
        activity.run_between_reads();
        let (active, last_idle, evicted) = activity.state_snapshot();
        if evicted {
            return;
        }
        if active == 0 {
            let deadline = last_idle + CIRCUIT_IDLE_TIMEOUT;
            tokio::select! {
                biased;
                res = changed.changed() => if res.is_err() { return },
                () = tokio::time::sleep_until(deadline) => {
                    if activity.state_snapshot() == (0, last_idle, false) {
                        return;
                    }
                }
            }
        } else if changed.changed().await.is_err() {
            return;
        }
    }
}

struct CircuitEntry {
    evict_token: CancellationToken,
    activity: CircuitActivity,
}

/// Tracks the admitted circuits of one service so the longest-idle circuit
/// with no active streams can be evicted when a new circuit arrives.
#[derive(Default)]
pub(super) struct CircuitPool {
    next_id: u64,
    entries: HashMap<u64, CircuitEntry>,
}

impl CircuitPool {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn insert(
        &mut self,
        evict_token: CancellationToken,
        activity: CircuitActivity,
    ) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.entries.insert(
            id,
            CircuitEntry {
                evict_token,
                activity,
            },
        );
        id
    }

    pub(super) fn prune_closed(&mut self) {
        self.entries
            .retain(|_, entry| !entry.evict_token.is_cancelled());
    }

    /// Evict the longest-idle circuit with no active streams; `None` when
    /// every circuit is currently active. Never evicts an active circuit.
    pub(super) fn evict_oldest_idle(&mut self) -> Option<u64> {
        let mut idle: Vec<(tokio::time::Instant, u64)> = self
            .entries
            .iter()
            .filter_map(|(&id, entry)| {
                let (active, last_idle, evicted) = entry.activity.state_snapshot();
                (!evicted && active == 0).then_some((last_idle, id))
            })
            .collect();
        idle.sort();
        for (_, id) in idle {
            let Some(entry) = self.entries.get(&id) else {
                continue;
            };
            if entry.activity.try_evict() {
                let Some(entry) = self.entries.remove(&id) else {
                    continue;
                };
                entry.evict_token.cancel();
                return Some(id);
            }
        }
        None
    }
}

/// Accept circuits from `accepted_rx` and admit at most `max_circuits`
/// concurrently. When at the limit, evict the longest-idle circuit with no
/// active streams; if every circuit is active, hold the new circuit pending
/// until a slot frees or the service shuts down.
pub(super) async fn serve_accepted_circuits<C, F, Fut>(
    accepted_rx: &mut mpsc::Receiver<C>,
    max_circuits: usize,
    children_token: &CancellationToken,
    mut spawn_circuit: F,
) where
    C: Send + 'static,
    F: FnMut(C, CancellationToken, CircuitActivity) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let idle_notify = Arc::new(tokio::sync::Notify::new());
    let mut circuits = tokio::task::JoinSet::new();
    let mut pool = CircuitPool::default();
    let mut pending: Option<C> = None;
    let mut accepted_closed = false;

    loop {
        if let Some(circuit) = pending.take() {
            // Finished handlers leave the pool before anything live is evicted.
            if pool.len() >= max_circuits {
                pool.prune_closed();
            }
            if pool.len() >= max_circuits {
                pool.evict_oldest_idle();
            }
            // The limit bounds live handlers, evicted ones included: any
            // finished handler frees a slot.
            if circuits.len() < max_circuits && pool.len() < max_circuits {
                let evict_token = children_token.child_token();
                let activity = CircuitActivity::new(idle_notify.clone());
                pool.insert(evict_token.clone(), activity.clone());
                // However the handler ends, its entry becomes prunable.
                let done = evict_token.clone().drop_guard();
                let work = spawn_circuit(circuit, evict_token, activity);
                circuits.spawn(async move {
                    let _done = done;
                    work.await;
                });
            } else {
                pending = Some(circuit);
            }
        }

        if pending.is_some() {
            // Every slot is active: wait for an idle circuit, a finished
            // task, or shutdown before admitting the pending circuit.
            tokio::select! {
                biased;
                () = children_token.cancelled() => break,
                result = circuits.join_next(), if !circuits.is_empty() => {
                    pool.prune_closed();
                    reap(result, "onion service circuit task failed");
                }
                () = idle_notify.notified() => {}
            }
            continue;
        }

        if accepted_closed {
            if circuits.is_empty() {
                break;
            }
            tokio::select! {
                biased;
                () = children_token.cancelled() => break,
                result = circuits.join_next() => {
                    reap(result, "onion service circuit task failed");
                }
            }
            continue;
        }

        tokio::select! {
            biased;
            () = children_token.cancelled() => break,
            result = circuits.join_next(), if !circuits.is_empty() => {
                reap(result, "onion service circuit task failed");
            }
            circuit = accepted_rx.recv() => match circuit {
                Some(circuit) => pending = Some(circuit),
                None => accepted_closed = true,
            },
        }
    }

    circuits.shutdown().await;
}

/// The two permits one forwarded stream holds for its whole life: the
/// per-service cap first, then the process-wide cap — always in that order,
/// so a stream its own service cannot admit never takes a global permit.
/// `None` when a semaphore is closed (process teardown only).
pub(super) async fn acquire_stream_permits(
    per_service: &Arc<Semaphore>,
    global: &Arc<Semaphore>,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    tokio::time::timeout(STREAM_PERMIT_TIMEOUT, async {
        let per_service = per_service.clone().acquire_owned().await.ok()?;
        let global = global.clone().acquire_owned().await.ok()?;
        Some((per_service, global))
    })
    .await
    .ok()?
}

/// Consume the `StreamRequest`s of one accepted rendezvous (one client
/// circuit): per request, resolve the virtual port against the pre-resolved
/// targets, take the per-service and process-wide permits, and forward.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_stream_requests(
    mut stream_requests: impl Stream<Item = StreamRequest> + Unpin,
    targets: Arc<HashMap<u16, String>>,
    semaphore: Arc<Semaphore>,
    global: Arc<Semaphore>,
    warning: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    token: CancellationToken,
    circuit_activity: CircuitActivity,
    activity: Option<GroupActivity>,
) {
    let mut forwarding_tasks = tokio::task::JoinSet::new();
    let mut idle = std::pin::pin!(wait_for_idle(circuit_activity.clone()));
    let cancelled = loop {
        let request = tokio::select! {
            biased;
            () = token.cancelled() => break true,
            () = &mut idle => break true,
            Some(_) = forwarding_tasks.join_next(), if !forwarding_tasks.is_empty() => continue,
            request = stream_requests.next() => match request {
                Some(request) => request,
                None => break false, // client circuit closed
            },
        };
        // Mark the circuit active as soon as a request arrives so an
        // in-flight request is never treated as idle, and refuse the
        // request if the circuit was already evicted.
        let Some(circuit_guard) = circuit_activity.try_start_request() else {
            break true;
        };

        let port = requested_port(request.request());
        let Some(addr) = target_for_port(&targets, port) else {
            trace!(
                ?port,
                "onion service: rejecting stream for unknown or unresolved port"
            );
            let _ = tokio::select! {
                biased;
                () = token.cancelled() => break true,
                () = &mut idle => break true,
                result = request.reject(end_done()) => result,
            };
            continue;
        };

        let permits = tokio::select! {
            biased;
            () = token.cancelled() => break true,
            () = &mut idle => break true,
            permits = acquire_stream_permits(&semaphore, &global) => permits,
        };
        let Some((permit, global_permit)) = permits else {
            // Timeout or closed semaphores reject this request without
            // terminating the circuit; a later request may still be served.
            let _ = tokio::select! {
                biased;
                () = token.cancelled() => break true,
                () = &mut idle => break true,
                result = request.reject(end_done()) => result,
            };
            continue;
        };
        forwarding_tasks.spawn(handle_stream_request(
            request,
            addr.to_owned(),
            permit,
            global_permit,
            warning.clone(),
            activity.clone(),
            circuit_guard,
        ));
    };

    if cancelled {
        // Cancelling a JoinSet aborts and joins every active forward.
        forwarding_tasks.shutdown().await;
    } else {
        // The circuit may close while accepted streams continue; keep them
        // owned by this parent until completion, unless shutdown wins.
        while !forwarding_tasks.is_empty() {
            tokio::select! {
                biased;
                () = token.cancelled() => {
                    forwarding_tasks.shutdown().await;
                    return;
                }
                () = &mut idle => {
                    forwarding_tasks.shutdown().await;
                    break;
                }
                _ = forwarding_tasks.join_next() => {}
            }
        }
    }
}

/// Connect to the configured target, bounded by `timeout` (mapped to TimedOut).
pub(super) async fn connect_to_target(
    target: impl tokio::net::ToSocketAddrs,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        Ok(result) => result,
        Err(_elapsed) => Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "target connect timed out",
        )),
    }
}

/// Serve one accepted stream: connect to the local target FIRST
/// (connect-before-accept), then accept the client stream (CONNECTED) and
/// copy in both directions. A failed target connect rejects the stream, so
/// CONNECTED is never sent for a dead target.
async fn handle_stream_request(
    request: StreamRequest,
    target: String,
    _permit: OwnedSemaphorePermit,
    _global_permit: OwnedSemaphorePermit,
    warning: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    activity: Option<GroupActivity>,
    _circuit_activity: CircuitActivityGuard,
) {
    let tcp = match connect_to_target(target.as_str(), TARGET_CONNECT_TIMEOUT).await {
        Ok(tcp) => tcp,
        Err(error) => {
            let now = tokio::time::Instant::now();
            let should_warn = warning
                .lock()
                .map(|mut last| {
                    let due =
                        last.is_none_or(|last| now.duration_since(last) >= Duration::from_secs(60));
                    if due {
                        *last = Some(now);
                    }
                    due
                })
                .unwrap_or(false);
            if should_warn {
                warn!(target = %target, %error, "onion service target connection failed; failures are rate limited");
            } else {
                debug!(target = %target, %error, "onion service: target connect failed; rejecting the stream");
            }
            if let Err(error) = request.reject(end_done()).await {
                debug!(%error, "onion service: failed to send END after a failed target connect");
            }
            return;
        }
    };
    let data_stream = match request.accept(Connected::new_empty()).await {
        Ok(data_stream) => data_stream,
        Err(error) => {
            debug!(%error, "onion service: client stream vanished before accept");
            return;
        }
    };
    // DataStream speaks the futures traits; wrap it for tokio's forwarding
    // (which handles half-close and the idle timeout). The RAII forwarding
    // lease is held for the whole copy in both directions.
    let _forwarding = activity.as_ref().map(|activity| activity.forwarding());
    if let Err(error) = forward(data_stream.compat(), tcp).await {
        trace!(target = %target, %error, "onion service: forwarding ended with an I/O error");
    }
}
