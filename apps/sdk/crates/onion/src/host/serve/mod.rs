//! Per-service request serving: consume rendezvous requests, accept streams,
//! and forward each accepted stream to the configured local target; plus the
//! per-service manager task (launch, address wait, supervision, relaunch),
//! the status logger, and the launch helpers they need. Aborting any owner
//! drops its `JoinSet` and aborts descendants; graceful cancellation awaits
//! children before returning.
//!
//! Concurrency: rendezvous handshakes and accepted circuits are bounded per
//! service. Stream permits are process-wide (512), fairly divided per service
//! by [`per_service_stream_cap`]. Forwarding pairs carry a 5-minute idle
//! timeout, and the local target is connected BEFORE the client stream is
//! accepted (connect-before-accept).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use futures::StreamExt;
use proxy_config::OnionServiceEntry;
use safelog::DisplayRedacted as _;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tor_hsservice::RunningOnionService;
use tor_socks5_runtime::tor_watchdog::TorHandle;
use tracing::{debug, error, info, warn, Instrument as _};

mod circuits;

use circuits::MAX_CONCURRENT_STREAMS_PER_CIRCUIT;
#[cfg(test)]
use circuits::*;
pub(crate) use circuits::{per_service_stream_cap, port_map, serve_service};

#[cfg(test)]
mod circuit_pool_tests;
#[cfg(test)]
mod tests;

use super::start_gate;
use super::status::{
    problem_summary, secs, secs_since, ServiceState, ServiceStatus, StatusTracker,
};
use super::ServiceFailure;
use crate::keys;

/// Maximum concurrent forwarded connections per onion service (each is a
/// plain local pair, but unbounded spawns would exhaust fds/memory).
pub(crate) const MAX_CONCURRENT_STREAMS: usize = 256;
/// Maximum concurrent forwarded connections across ALL services together.
pub(crate) const MAX_TOTAL_CONCURRENT_STREAMS: usize = 512;
/// First relaunch delay; doubles up to [`RETRY_DELAY_MAX`] and stays there.
const RETRY_DELAY_INITIAL: Duration = Duration::from_secs(30);
/// Upper bound on the launch retry backoff.
const RETRY_DELAY_MAX: Duration = Duration::from_secs(300);

fn retry_delay_after(delay: Duration, observed_reachable: bool) -> Duration {
    if observed_reachable {
        RETRY_DELAY_INITIAL
    } else {
        delay
    }
}
/// Poll interval while waiting for the `.onion` address to become available.
const ADDRESS_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// Total budget for the address wait (lookup/generation: seconds, not the
/// much longer descriptor publication).
const ADDRESS_WAIT_LIMIT: Duration = Duration::from_secs(120);

/// Log status transitions of one service (INFO normal lifecycle, WARN when
/// degraded; every transition is published to `tracker`). `started` fires on
/// the first terminal status — the launch-phase slot release (see
/// `start_gate`). `broken` fires on a Broken report (terminal, unrecoverable)
/// — the supervision relaunch signal; the logger then returns. Every line
/// carries the time since `launched_at`, and the degraded ones arti's problem.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn log_status_events(
    mut events: tor_hsservice::status::OnionServiceStatusStream,
    nickname: String,
    address: String,
    launched_at: tokio::time::Instant,
    started: tokio::sync::oneshot::Sender<()>,
    broken: Option<tokio::sync::oneshot::Sender<()>>,
    tracker: StatusTracker,
    token: CancellationToken,
    ever_reachable: Arc<std::sync::atomic::AtomicBool>,
) {
    // The stream yields the current status first, then every change; dedupe.
    let mut last: Option<tor_hsservice::status::State> = None;
    // The FIRST terminal status fires the slot release; later ones find
    // `None` — exactly-once is enough here.
    let mut started = Some(started);
    let mut broken = broken;
    let release = |started: &mut Option<tokio::sync::oneshot::Sender<()>>| {
        started.take().map(|s| s.send(()));
    };
    loop {
        let status = tokio::select! {
            biased;
            () = token.cancelled() => return,
            status = events.next() => match status {
                Some(status) => status,
                None => return,
            },
        };
        let state = status.state();
        // A freshly launched service reports Shutdown before Bootstrapping.
        let initial_shutdown = last.is_none() && state == tor_hsservice::status::State::Shutdown;
        if last == Some(state) || initial_shutdown {
            last = Some(state);
            continue;
        }
        let previous = last;
        last = Some(state);
        let since_launch_s = secs_since(launched_at);
        let problem = problem_summary(status.current_problem());
        match state {
            tor_hsservice::status::State::Running => {
                release(&mut started);
                ever_reachable.store(true, std::sync::atomic::Ordering::Relaxed);
                set_status(&tracker, &nickname, ServiceStatus::Running);
                info!(nickname = %nickname, %address, since_launch_s, ?previous, "onion service reachable");
            }
            tor_hsservice::status::State::Broken => {
                release(&mut started);
                set_status(&tracker, &nickname, ServiceStatus::Broken);
                warn!(nickname = %nickname, %address, since_launch_s, ?previous, %problem, "onion service is broken");
                // Broken is terminal: fire the supervision signal and stop
                // logging; the service is relaunched by `service_manager`.
                if let Some(broken) = broken.take() {
                    let _ = broken.send(());
                }
                return;
            }
            tor_hsservice::status::State::DegradedReachable => {
                release(&mut started);
                ever_reachable.store(true, std::sync::atomic::Ordering::Relaxed);
                set_status(&tracker, &nickname, ServiceStatus::DegradedReachable);
                warn!(
                    nickname = %nickname, %address, since_launch_s, ?previous, %problem,
                    "onion service reachable but degraded"
                );
            }
            tor_hsservice::status::State::DegradedUnreachable
            | tor_hsservice::status::State::Recovering => {
                let status = if state == tor_hsservice::status::State::DegradedUnreachable {
                    ServiceStatus::DegradedUnreachable
                } else {
                    ServiceStatus::Recovering
                };
                set_status(&tracker, &nickname, status);
                warn!(
                    nickname = %nickname, %address, since_launch_s, ?previous, %problem,
                    "onion service unreachable, attempting recovery"
                );
            }
            tor_hsservice::status::State::Bootstrapping => {
                set_status(&tracker, &nickname, ServiceStatus::Bootstrapping);
                info!(nickname = %nickname, since_launch_s, ?previous, "onion service bootstrapping");
            }
            tor_hsservice::status::State::Shutdown => {
                info!(nickname = %nickname, "onion service shut down");
            }
            _ => {
                debug!(nickname = %nickname, ?state, "onion service status changed");
            }
        }
    }
}

/// Publish one service state with no failure detail.
fn set_status(tracker: &StatusTracker, nick: &str, status: ServiceStatus) {
    tracker.set(
        nick,
        ServiceState {
            status,
            failure: None,
        },
    );
}

/// Publish a `Failed` state with a failure detail.
fn set_failure(tracker: &StatusTracker, nick: &str, failure: ServiceFailure) {
    tracker.set(
        nick,
        ServiceState {
            status: ServiceStatus::Failed,
            failure: Some(failure),
        },
    );
}

/// Why `supervise_children` returned: token fired, or a serving task failed.
enum SupervisionOutcome {
    Cancelled,
    Restart(&'static str),
}

/// Wait for shutdown or for a supervised serving task to fail. `broken`
/// fires on a terminal Broken report; a dropped sender means the status
/// stream ended without a report.
async fn supervise_children(
    children: &mut tokio::task::JoinSet<()>,
    token: &CancellationToken,
    mut broken: tokio::sync::oneshot::Receiver<()>,
) -> SupervisionOutcome {
    tokio::select! {
        biased;
        () = token.cancelled() => SupervisionOutcome::Cancelled,
        Some(result) = children.join_next(), if !children.is_empty() => match result {
            Ok(()) => SupervisionOutcome::Restart("serving task exited unexpectedly"),
            Err(e) if e.is_cancelled() => SupervisionOutcome::Restart("serving task was aborted"),
            Err(e) => {
                warn!(%e, "onion service serving task panicked");
                SupervisionOutcome::Restart("serving task panicked")
            }
        },
        result = &mut broken => match result {
            Ok(()) => SupervisionOutcome::Restart("service reports a broken state"),
            Err(_) => SupervisionOutcome::Restart("service status stream ended"),
        },
    }
}

/// Build arti's config for a (pre-validated) nickname.
pub(crate) fn build_config(
    nick: tor_hsservice::HsNickname,
) -> anyhow::Result<tor_hsservice::OnionServiceConfig> {
    tor_hsservice::config::OnionServiceConfigBuilder::default()
        .nickname(nick)
        // arti tears down a circuit that opens more streams than this;
        // kept equal to the per-service cap.
        .max_concurrent_streams_per_circuit(MAX_CONCURRENT_STREAMS_PER_CIRCUIT)
        .build()
        .context("building the onion service configuration")
}

/// The outcome of waiting for the `.onion` address.
enum AddressWait<T> {
    Available(T),
    Cancelled,
    TimedOut,
}

/// Poll for the service's `.onion` address, bounded by [`ADDRESS_WAIT_LIMIT`].
/// cancel-safe: only polls `onion_address()` and a timer; cancellation leaves
/// the service owned by its caller.
async fn wait_for_address(
    service: &Arc<RunningOnionService>,
    token: &CancellationToken,
    nick: &str,
) -> AddressWait<tor_hscrypto::pk::HsId> {
    wait_for_address_with(|| service.onion_address(), token, nick).await
}

/// The wait itself, over an injectable address source (the test seam).
async fn wait_for_address_with<T>(
    mut poll: impl FnMut() -> Option<T>,
    token: &CancellationToken,
    nick: &str,
) -> AddressWait<T> {
    let deadline = tokio::time::Instant::now() + ADDRESS_WAIT_LIMIT;
    loop {
        if let Some(address) = poll() {
            return AddressWait::Available(address);
        }
        if tokio::time::Instant::now() >= deadline {
            error!(
                nickname = %nick,
                waited = ?ADDRESS_WAIT_LIMIT,
                "onion service address never became available"
            );
            return AddressWait::TimedOut;
        }
        tokio::select! {
            biased;
            () = token.cancelled() => return AddressWait::Cancelled,
            () = tokio::time::sleep(ADDRESS_POLL_INTERVAL) => {}
        }
    }
}

/// Mark one service `Stopped` (the manager returned: shutdown/cancellation).
fn mark_stopped(tracker: &StatusTracker, nick: &str) {
    set_status(tracker, nick, ServiceStatus::Stopped);
}

/// Launch (and if necessary relaunch) one service, then keep it alive until
/// shutdown. Holding the `Arc<RunningOnionService>` keeps the service
/// published. Each attempt holds a `start_gate` slot until terminal status,
/// the 90 s cap, or shutdown; retries sleep a doubling, ±20%-spread backoff.
/// Serving tasks are supervised (`supervise_children`): a broken or failed
/// serving task tears the service down and relaunches it. cancel-safe.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn service_manager(
    handle: TorHandle,
    entry: OnionServiceEntry,
    expected_address: String,
    gate: start_gate::StartGate,
    stream_cap: usize,
    global_streams: Arc<Semaphore>,
    token: CancellationToken,
    tracker: StatusTracker,
    activity: Option<super::GroupActivity>,
    #[cfg(test)] service_launched: Option<Arc<super::ServiceLaunchedHook>>,
    #[cfg(test)] serve_started: Option<Arc<super::ServeStartedHook>>,
) {
    let nick = entry.nickname.clone();
    if token.is_cancelled() {
        mark_stopped(&tracker, &nick);
        return;
    }
    // `Failed` is the only status the manager pairs with a failure detail.
    let failed = |f: ServiceFailure| set_failure(&tracker, &nick, f);
    let nick_hs = match keys::nickname(&nick) {
        Ok(nick) => nick,
        Err(error) => {
            failed(ServiceFailure::InvalidNickname);
            error!(nickname = %nick, %error, "invalid onion service nickname; service not started");
            return;
        }
    };
    let config = match build_config(nick_hs) {
        Ok(config) => config,
        Err(error) => {
            failed(ServiceFailure::InvalidConfig);
            error!(nickname = %nick, %error, "invalid onion service configuration; service not started");
            return;
        }
    };
    let ports = port_map(&entry.ports);
    let semaphore = Arc::new(Semaphore::new(stream_cap));

    let mut delay = RETRY_DELAY_INITIAL;
    loop {
        set_status(&tracker, &nick, ServiceStatus::WaitingForSlot);
        let tunnel = tokio::select! {
            biased;
            () = token.cancelled() => {
                mark_stopped(&tracker, &nick);
                return;
            }
            tunnel = handle.tunnel() => tunnel,
        };
        let Some(tunnel) = tunnel else {
            debug!(nickname = %nick, "onion service launch aborted: Tor is shutting down");
            mark_stopped(&tracker, &nick);
            return;
        };

        // Hold one of at most MAX_STARTING launch slots until terminal status,
        // the 90 s slot cap, or shutdown.
        {
            let queued_at = tokio::time::Instant::now();
            let Some(slot) = gate.acquire(&token).await else {
                debug!(nickname = %nick, "onion service launch aborted: shutting down while waiting for a launch slot");
                mark_stopped(&tracker, &nick);
                return;
            };
            if token.is_cancelled() {
                mark_stopped(&tracker, &nick);
                return;
            }
            info!(
                nickname = %nick,
                waited_s = secs_since(queued_at),
                slots_in_use = gate.in_use(),
                "onion service got a launch slot"
            );
            let launched_at = tokio::time::Instant::now();
            match tunnel.raw().launch_onion_service(config.clone()) {
                Ok(Some((service, rend_requests))) => {
                    #[cfg(test)]
                    if let Some(on_launch) = &service_launched {
                        on_launch(&service);
                    }
                    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
                    // The slot holder releases it at terminal status/90 s cap/shutdown.
                    let mut slot_holder = tokio::task::JoinSet::new();
                    let held_token = token.clone();
                    let held_nick = nick.clone();
                    slot_holder.spawn(async move {
                        let (reason, held) = slot.hold_until_started(started_rx, held_token).await;
                        info!(
                            nickname = %held_nick,
                            reason = reason.as_str(),
                            held_s = secs(held),
                            "onion service launch slot released"
                        );
                    });
                    match wait_for_address(&service, &token, &nick).await {
                        AddressWait::Available(address) => {
                            let actual = address.display_unredacted().to_string();
                            if actual != expected_address {
                                slot_holder.shutdown().await;
                                drop(rend_requests);
                                drop(service);
                                error!(
                                    nickname = %nick,
                                    expected_address = %expected_address,
                                    actual_address = %actual,
                                    "launched onion service address does not match prepared identity; service not served"
                                );
                                failed(ServiceFailure::AddressMismatch);
                                return;
                            }
                            set_status(&tracker, &nick, ServiceStatus::Bootstrapping);
                            info!(
                                nickname = %nick,
                                address = %address.display_unredacted(),
                                address_after_s = secs_since(launched_at),
                                "onion service address available: onion service starting"
                            );
                            #[cfg(test)]
                            if let Some(on_serve) = &serve_started {
                                on_serve();
                            }
                            let (broken_tx, broken_rx) = tokio::sync::oneshot::channel();
                            let mut children = tokio::task::JoinSet::new();
                            children.spawn(
                                serve_service(
                                    service.clone(),
                                    rend_requests,
                                    ports.clone(),
                                    semaphore.clone(),
                                    global_streams.clone(),
                                    token.clone(),
                                    activity.clone(),
                                )
                                .instrument(tracing::info_span!("onion_service", nickname = %nick)),
                            );
                            let ever_reachable =
                                Arc::new(std::sync::atomic::AtomicBool::new(false));
                            let status_reachable = ever_reachable.clone();
                            children.spawn(log_status_events(
                                service.status_events(),
                                nick.clone(),
                                address.display_unredacted().to_string(),
                                launched_at,
                                started_tx,
                                Some(broken_tx),
                                tracker.clone(),
                                token.clone(),
                                status_reachable,
                            ));
                            match supervise_children(&mut children, &token, broken_rx).await {
                                SupervisionOutcome::Cancelled => {
                                    children.shutdown().await;
                                    slot_holder.shutdown().await;
                                    info!(nickname = %nick, "onion service stopped");
                                    mark_stopped(&tracker, &nick);
                                    return;
                                }
                                SupervisionOutcome::Restart(reason) => {
                                    children.shutdown().await;
                                    delay = retry_delay_after(
                                        delay,
                                        ever_reachable
                                            .swap(false, std::sync::atomic::Ordering::Relaxed),
                                    );
                                    slot_holder.shutdown().await; // releases the StartSlot
                                    drop(service); // unpublish
                                    warn!(
                                        nickname = %nick,
                                        reason,
                                        retry_in = ?delay,
                                        "onion service serving tasks failed; relaunching"
                                    );
                                    set_status(&tracker, &nick, ServiceStatus::Recovering);
                                }
                            }
                        }
                        // Shutdown while waiting: still `Stopped`, no "stopped" log.
                        AddressWait::Cancelled => {
                            slot_holder.shutdown().await;
                            mark_stopped(&tracker, &nick);
                            return;
                        }
                        AddressWait::TimedOut => {
                            slot_holder.shutdown().await;
                            failed(ServiceFailure::AddressUnavailable {
                                limit: ADDRESS_WAIT_LIMIT,
                            });
                            return;
                        }
                    }
                }
                Ok(None) => {
                    failed(ServiceFailure::RejectedByTorClient);
                    error!(nickname = %nick, "onion service was rejected by the Tor client (disabled configuration); not retried");
                    return;
                }
                Err(error) => {
                    error!(nickname = %nick, %error, retry_in = ?delay, "failed to launch onion service; retrying");
                }
            }
        }

        tokio::select! {
            biased;
            () = token.cancelled() => {
                mark_stopped(&tracker, &nick);
                return;
            }
            () = tokio::time::sleep(super::backoff_spread(delay)) => {}
        }
        delay = (delay * 2).min(RETRY_DELAY_MAX);
    }
}
