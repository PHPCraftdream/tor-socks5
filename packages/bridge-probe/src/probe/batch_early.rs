use super::{round_from_reports, Report, MAX_INFLIGHT_PROBES};
use crate::probe::{Outcome, ProbeRound};
use bridge_line::BridgeLine;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Semaphore};
use tokio::time::Instant;

/// Generic early-finish probe core, parameterised over the per-bridge probe future.
///
/// Spawns one `tokio::spawn` task per bridge (bounded by [`MAX_INFLIGHT_PROBES`]).
/// Stops early once at least `min_alive` reachable reports have arrived AND
/// `gather_window` has elapsed since that threshold was first reached (provided
/// at least one bridge is still pending). Any bridge that has not yet answered
/// is placed in `round.unmeasured` (never counted dead) while its background
/// task keeps running and delivers its late report through the returned receiver.
pub(crate) async fn probe_batch_early_with<F, Fut>(
    bridges: Vec<BridgeLine>,
    min_alive: usize,
    gather_window: Duration,
    probe_fn: F,
) -> (ProbeRound, mpsc::Receiver<Report>)
where
    F: Fn(BridgeLine) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Outcome> + Send + 'static,
{
    if bridges.is_empty() {
        let (_tx, rx) = mpsc::channel(1);
        return (ProbeRound::default(), rx);
    }

    let total = bridges.len();
    let (tx_int, mut rx_int) = mpsc::channel::<(usize, Report)>(total.max(1));
    let (tx_out, rx_out) = mpsc::channel::<Report>(total.max(1));
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_PROBES));
    let probe_fn = Arc::new(probe_fn);

    let mut pending: Vec<Option<BridgeLine>> = Vec::with_capacity(total);
    for (idx, bridge) in bridges.into_iter().enumerate() {
        pending.push(Some(bridge.clone()));
        let tx_int = tx_int.clone();
        let sem = Arc::clone(&sem);
        let probe_fn = Arc::clone(&probe_fn);
        tokio::spawn(async move {
            let _permit = sem
                .acquire_owned()
                .await
                .expect("probe semaphore never closed");
            let outcome = probe_fn(bridge.clone()).await;
            let report = Report { bridge, outcome };
            let _ = tx_int.send((idx, report)).await;
        });
    }
    // Drop our own sender so the internal channel closes once all spawned
    // tasks finish. `tx_out` is handed to the relay task below only when the
    // round was cut early; otherwise it is dropped so the returned receiver
    // closes immediately and empty (no report is replayed twice).
    drop(tx_int);

    let mut reports: Vec<Report> = Vec::with_capacity(total);
    let mut alive_count: usize = 0;
    let mut gather_deadline: Option<Instant> = None;

    loop {
        if let Some(deadline) = gather_deadline {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(deadline) => {
                    break;
                }
                maybe_item = rx_int.recv() => {
                    match maybe_item {
                        Some((idx, report)) => {
                            pending[idx] = None;
                            if report.is_reachable() {
                                alive_count += 1;
                            }
                            reports.push(report);
                            if reports.len() == total {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        } else {
            match rx_int.recv().await {
                Some((idx, report)) => {
                    pending[idx] = None;
                    if report.is_reachable() {
                        alive_count += 1;
                    }
                    reports.push(report);
                    if reports.len() == total {
                        break;
                    }
                    if min_alive > 0 && alive_count >= min_alive {
                        gather_deadline = Some(Instant::now() + gather_window);
                    }
                }
                None => break,
            }
        }
    }

    let mut has_outstanding = false;
    for bridge in pending.into_iter().flatten() {
        has_outstanding = true;
        reports.push(Report {
            bridge,
            outcome: Outcome::Unmeasured {
                reason: "probe still in flight after early-finish window".to_string(),
            },
        });
    }

    if has_outstanding {
        // Early cut with probes still in flight: relay every remaining report
        // (each arriving exactly once, only through `rx_int`) to the returned
        // receiver. Closing `tx_out` when the relay ends closes `rx_out` once
        // the last probe has finished.
        tokio::spawn(async move {
            while let Some((_, report)) = rx_int.recv().await {
                if tx_out.send(report).await.is_err() {
                    break;
                }
            }
        });
    } else {
        drop(tx_out);
    }

    (round_from_reports(reports), rx_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn test_bridge(idx: u16) -> BridgeLine {
        BridgeLine::from_str(&format!("192.0.2.{}:443", idx + 1)).expect("valid test bridge line")
    }

    /// A complete round returns at once and replays nothing on the late
    /// channel.
    #[tokio::test(start_paused = true)]
    async fn a_full_round_returns_without_the_window_and_replays_nothing() {
        let gather_window = Duration::from_secs(1);
        let bridges: Vec<BridgeLine> = (0..2).map(test_bridge).collect();

        let start = Instant::now();
        let (round, mut rx) = probe_batch_early_with(bridges, 1, gather_window, |_b| async {
            Outcome::Reachable {
                latency: Duration::from_millis(1),
            }
        })
        .await;

        assert!(start.elapsed() < gather_window);
        assert_eq!(round.alive.len(), 2);
        assert!(round.unmeasured.is_empty());
        assert!(
            rx.recv().await.is_none(),
            "round was complete: receiver must be closed and empty, no replayed reports"
        );
    }

    /// `public_only` selects the downloaded-bridge policy, which refuses a
    /// loopback address; the configured-bridge policy probes it.
    #[tokio::test]
    async fn public_only_refuses_a_loopback_bridge_and_owner_mode_probes_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let bridge = BridgeLine::from_str(&address.to_string()).expect("loopback bridge line");

        for (public_only, reachable) in [(false, 1), (true, 0)] {
            let (round, _late) = super::super::probe_round_early_with_policy(
                vec![bridge.clone()],
                Duration::from_secs(5),
                crate::ResolverPolicy::default(),
                public_only,
                1,
                Duration::from_millis(10),
            )
            .await;
            assert_eq!(round.alive.len(), reachable, "public_only = {public_only}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn early_finish_returns_after_window_and_marks_silent_unmeasured() {
        let per_bridge_timeout = Duration::from_secs(30);
        let gather_window = Duration::from_secs(1);
        let min_alive = 3;

        let bridges: Vec<BridgeLine> = (0..30).map(test_bridge).collect();
        let silent_addr = bridges[29].addr;

        let start = Instant::now();
        let (round, mut rx) = probe_batch_early_with(bridges, min_alive, gather_window, move |b| {
            let is_silent = b.addr == silent_addr;
            async move {
                if is_silent {
                    tokio::time::sleep(per_bridge_timeout).await;
                    Outcome::Unreachable {
                        reason: "timed out".to_string(),
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Outcome::Reachable {
                        latency: Duration::from_millis(10),
                    }
                }
            }
        })
        .await;

        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "expected early finish shortly after 1s gather window, got {elapsed:?}"
        );
        assert!(
            elapsed >= gather_window,
            "expected gather window to elapse, got {elapsed:?}"
        );
        assert_eq!(round.alive.len(), 29);
        assert_eq!(round.unmeasured.len(), 1);
        assert_eq!(round.unmeasured[0].addr, silent_addr);

        // rx_out must yield exactly the silent bridge's report (no replayed
        // fast ones), once the late probe finishes, then close.
        tokio::time::advance(per_bridge_timeout + Duration::from_secs(1)).await;
        let late = rx.recv().await.expect("late silent report through rx_out");
        assert_eq!(late.bridge.addr, silent_addr);
        assert!(matches!(late.outcome, Outcome::Unreachable { .. }));
        assert!(rx.recv().await.is_none(), "no duplicates, then closed");
    }

    #[tokio::test(start_paused = true)]
    async fn fewer_than_min_alive_waits_for_all_reports() {
        let per_bridge_timeout = Duration::from_secs(10);
        let gather_window = Duration::from_secs(1);
        let min_alive = 4;

        let bridges: Vec<BridgeLine> = (0..5).map(test_bridge).collect();

        let start = Instant::now();
        let (round, mut rx) = probe_batch_early_with(bridges, min_alive, gather_window, move |b| {
            let octet = match b.addr.ip() {
                std::net::IpAddr::V4(v4) => v4.octets()[3],
                std::net::IpAddr::V6(_) => unreachable!(),
            };
            async move {
                if octet <= 2 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Outcome::Reachable {
                        latency: Duration::from_millis(10),
                    }
                } else {
                    tokio::time::sleep(per_bridge_timeout).await;
                    Outcome::Unreachable {
                        reason: "timed out".to_string(),
                    }
                }
            }
        })
        .await;

        let elapsed = start.elapsed();
        assert!(
            elapsed >= per_bridge_timeout,
            "expected full wait for all reports when fewer than min_alive answer, got {elapsed:?}"
        );
        assert_eq!(round.alive.len(), 2);
        assert!(round.unmeasured.is_empty());
        assert!(
            rx.recv().await.is_none(),
            "receiver should be closed after all bridges reported"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn late_report_delivered_through_receiver_and_channel_closes() {
        let per_bridge_timeout = Duration::from_secs(20);
        let gather_window = Duration::from_secs(1);
        let min_alive = 2;

        let bridges: Vec<BridgeLine> = (0..3).map(test_bridge).collect();
        let silent_addr = bridges[2].addr;

        let (round, mut rx) = probe_batch_early_with(bridges, min_alive, gather_window, move |b| {
            let is_silent = b.addr == silent_addr;
            async move {
                if is_silent {
                    tokio::time::sleep(per_bridge_timeout).await;
                    Outcome::Unreachable {
                        reason: "late timeout".to_string(),
                    }
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    Outcome::Reachable {
                        latency: Duration::from_millis(5),
                    }
                }
            }
        })
        .await;

        assert_eq!(round.alive.len(), 2);
        assert_eq!(round.unmeasured.len(), 1);
        assert_eq!(round.unmeasured[0].addr, silent_addr);

        // The silent probe finishes at per_bridge_timeout; its report is the
        // ONLY thing that must come through rx_out, then the channel closes.
        tokio::time::advance(per_bridge_timeout + Duration::from_secs(1)).await;
        let late = rx
            .recv()
            .await
            .expect("should receive late report for silent bridge");
        assert_eq!(late.bridge.addr, silent_addr);
        assert!(matches!(late.outcome, Outcome::Unreachable { .. }));
        assert!(
            rx.recv().await.is_none(),
            "channel should close after all bridges reported"
        );
    }

    /// Split-pool regression test (mirrors `probe_round_early_split_with_policy`
    /// semantics through the injectable core): 29 fast "public" bridges + 1
    /// silent "manual" bridge. The call must return after the SHARED 1s
    /// gather window — not after the manual bridge's per-bridge timeout — and
    /// each fake probe must have seen the source its classifier chose.
    #[tokio::test(start_paused = true)]
    async fn split_pool_uses_one_shared_window_and_correct_sources() {
        use std::sync::Mutex;

        let per_bridge_timeout = Duration::from_secs(30);
        let gather_window = Duration::from_secs(1);
        let min_alive = 3;

        let bridges: Vec<BridgeLine> = (0..30).map(test_bridge).collect();
        let manual_addr = bridges[29].addr;
        let seen: Arc<Mutex<Vec<(std::net::SocketAddr, bool)>>> = Arc::new(Mutex::new(Vec::new()));

        let start = Instant::now();
        let seen_for_probe = Arc::clone(&seen);
        let (round, mut rx) = probe_batch_early_with(bridges, min_alive, gather_window, move |b| {
            let is_public = b.addr != manual_addr;
            seen_for_probe
                .lock()
                .expect("seen lock")
                .push((b.addr, is_public));
            async move {
                if is_public {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Outcome::Reachable {
                        latency: Duration::from_millis(10),
                    }
                } else {
                    tokio::time::sleep(per_bridge_timeout).await;
                    Outcome::Unreachable {
                        reason: "timed out".to_string(),
                    }
                }
            }
        })
        .await;

        let elapsed = start.elapsed();
        assert!(
            elapsed < per_bridge_timeout,
            "must return after the shared 1s window, not the manual bridge's 30s timeout, got {elapsed:?}"
        );
        assert!(elapsed >= gather_window);
        assert_eq!(round.alive.len(), 29);
        assert_eq!(round.unmeasured.len(), 1);
        assert_eq!(round.unmeasured[0].addr, manual_addr);

        let seen = seen.lock().expect("seen lock").clone();
        assert_eq!(seen.len(), 30, "every bridge probed exactly once");
        for (addr, is_public) in seen {
            assert_eq!(is_public, addr != manual_addr, "wrong source for {addr}");
        }

        tokio::time::advance(per_bridge_timeout + Duration::from_secs(1)).await;
        let late = rx
            .recv()
            .await
            .expect("late report for manual bridge through rx_out");
        assert_eq!(late.bridge.addr, manual_addr);
        assert!(rx.recv().await.is_none(), "no duplicates, then closed");
    }
}
