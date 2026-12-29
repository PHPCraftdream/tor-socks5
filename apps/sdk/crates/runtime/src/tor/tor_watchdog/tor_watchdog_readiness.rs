use super::{runtime, BridgeLine, CancellationToken, Duration, Path, TorHealth, TorTunnel};
use futures::{stream::FuturesUnordered, StreamExt};
use std::future::Future;
use tokio::time::Instant;

const LIMIT: usize = 8;
const BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Ready(usize),
    NotReady,
    UnsupportedPtOnly,
    Cancelled,
}

pub(super) fn success_age(started: Instant, success: Option<Instant>) -> Duration {
    success.unwrap_or(started).elapsed()
}

pub(super) async fn guarded_heal<F: Future>(
    health: &TorHealth,
    generation: u64,
    route_current: impl FnOnce() -> bool,
    heal: impl FnOnce() -> F,
) -> Option<F::Output> {
    if !route_current() || health.success_snapshot().generation != generation {
        return None;
    }
    Some(heal().await)
}

pub(super) async fn check(
    tor: &TorTunnel,
    bridges: &[BridgeLine],
    path: &Path,
    cursor: &mut usize,
    token: &CancellationToken,
    #[cfg(test)] pending_pre: Option<&tokio::sync::Notify>,
) -> Outcome {
    #[cfg(test)]
    if let Some(entered) = pending_pre {
        return pre(bridges, cursor, token, |_| async {
            entered.notify_one();
            std::future::pending().await
        })
        .await;
    }
    if matches!(tor.configured_pre_endpoint(), Some(Some(_))) {
        return pre(bridges, cursor, token, |bridge| {
            crate::bridge_maintenance::pre_channel_ready(tor, bridge)
        })
        .await;
    }
    tokio::select! {
        biased;
        _ = token.cancelled() => Outcome::Cancelled,
        n = runtime::live_bridge_count_off_worker(path, bridges) => match n {
            0 => Outcome::NotReady,
            n => Outcome::Ready(n),
        },
    }
}

async fn pre<'a, F>(
    bridges: &'a [BridgeLine],
    cursor: &mut usize,
    token: &CancellationToken,
    probe: impl Fn(&'a BridgeLine) -> F,
) -> Outcome
where
    F: Future<Output = bool>,
{
    let deadline = Instant::now() + BUDGET;
    let plain: Vec<_> = bridges.iter().filter(|b| b.transport.is_none()).collect();
    if plain.is_empty() {
        return if bridges.is_empty() {
            Outcome::NotReady
        } else {
            Outcome::UnsupportedPtOnly
        };
    }
    let start = *cursor % plain.len();
    let count = LIMIT.min(plain.len());
    *cursor = (start + count) % plain.len();
    // Borrowed futures, not spawned tasks: every exit drops outstanding probes.
    let mut checks: FuturesUnordered<_> = (0..count)
        .map(|i| probe(plain[(start + i) % plain.len()]))
        .collect();
    let timer = tokio::time::sleep_until(deadline);
    tokio::pin!(timer);
    loop {
        tokio::select! {
            biased;
            _ = token.cancelled() => return Outcome::Cancelled,
            _ = &mut timer => return Outcome::NotReady,
            result = checks.next() => match result {
                Some(true) => return Outcome::Ready(1),
                Some(false) => continue,
                None => return Outcome::NotReady,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, future::pending};

    fn owners() -> Vec<BridgeLine> {
        (1..=9)
            .map(|i| {
                format!("192.0.2.{i}:443 1414141414141414141414141414141414141414")
                    .parse()
                    .unwrap()
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_while_eight_are_pending() {
        let bridges = owners();
        let entered = Cell::new(0);
        let token = CancellationToken::new();
        let mut cursor = 0;
        let work = pre(&bridges, &mut cursor, &token, |_| async {
            entered.set(entered.get() + 1);
            pending().await
        });
        tokio::pin!(work);
        assert!(futures::poll!(&mut work).is_pending());
        assert_eq!(entered.get(), 8);
        token.cancel();
        assert_eq!(work.await, Outcome::Cancelled);
    }

    #[tokio::test(start_paused = true)]
    async fn same_instant_success_vetoes_heal_even_when_one_probe_wins() {
        let health = TorHealth::default();
        health.record_success();
        let snapshot = health.success_snapshot();
        let bridges = owners();
        let token = CancellationToken::new();
        let release = &tokio::sync::Notify::new();
        let winner = &bridges[7];
        let mut cursor = 0;
        let work = pre(&bridges, &mut cursor, &token, |b| async move {
            if b == winner {
                release.notified().await;
                true
            } else {
                pending().await
            }
        });
        tokio::pin!(work);
        assert!(futures::poll!(&mut work).is_pending());
        health.record_success();
        let second = health.success_snapshot();
        assert_eq!(snapshot.instant, second.instant);
        assert_ne!(snapshot.generation, second.generation);
        release.notify_one();
        assert_eq!(work.await, Outcome::Ready(1));
        let resets = Cell::new(0);
        let result = guarded_heal(
            &health,
            snapshot.generation,
            || true,
            || {
                resets.set(resets.get() + 1);
                std::future::ready(())
            },
        )
        .await;
        assert_eq!(resets.get(), 0);
        assert_eq!(result, None, "a veto must not arm cooldown");
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_then_ninth_owner() {
        let bridges = owners();
        let token = CancellationToken::new();
        let mut cursor = 0;
        let start = Instant::now();
        let first = &bridges[0];
        let result = pre(&bridges, &mut cursor, &token, |b| async move {
            if b == first {
                tokio::time::sleep(Duration::from_secs(12)).await;
                false
            } else {
                pending().await
            }
        })
        .await;
        assert_eq!(result, Outcome::NotReady);
        assert_eq!(start.elapsed(), Duration::from_secs(15));
        let next = pre(&bridges, &mut cursor, &token, |b| {
            std::future::ready(b == &bridges[8])
        })
        .await;
        assert_eq!(next, Outcome::Ready(1));
    }

    #[tokio::test(start_paused = true)]
    async fn pt_only_is_not_an_empty_route() {
        let pt = "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0"
            .parse()
            .unwrap();
        let token = CancellationToken::new();
        let mut cursor = 0;
        let never = |_: &BridgeLine| -> std::future::Ready<bool> { panic!("unexpected probe") };
        assert_eq!(
            pre(&[pt], &mut cursor, &token, never).await,
            Outcome::UnsupportedPtOnly
        );
        assert_eq!(
            pre(&[], &mut cursor, &token, never).await,
            Outcome::NotReady
        );
    }

    #[tokio::test(start_paused = true)]
    async fn age_uses_record_time_not_observation_time() {
        let start = Instant::now();
        let health = TorHealth::default();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(
            success_age(start, health.success_snapshot().instant).as_secs(),
            60
        );
        health.record_success();
        tokio::time::advance(Duration::from_secs(37)).await;
        assert_eq!(
            success_age(start, health.success_snapshot().instant).as_secs(),
            37
        );
    }

    #[test]
    fn third_failure_sets_floor_not_ceiling() {
        for (n, configured, expected) in [(2, 300, 300), (3, 300, 1800), (3, 3600, 3600)] {
            assert_eq!(
                runtime::next_cooldown(n, Duration::from_secs(configured)).as_secs(),
                expected
            );
        }
    }
}
