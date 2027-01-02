//! Runs [`Monitor`] against the live tunnel.

use std::future::Future;
use std::time::{Duration, Instant};

use arti_wrapper::TorTunnel;
use tracing::{info, warn};

use super::super::{LIVE_PROBE_PORT, LIVE_PROBE_TARGET};
use super::health::{Action, Health, Monitor};
use super::link::{Link, Registration, NETWORK_CHANGED, WAKE};
use super::sleep::SleepDetector;

/// How often suspend is looked for. Timers do not wake a sleeping device.
const SLEEP_CHECK: Duration = Duration::from_secs(5);

struct State {
    monitor: Monitor,
    sleep: SleepDetector,
    started: Instant,
    published: Health,
}

impl State {
    fn now(&self) -> Duration {
        self.started.elapsed()
    }

    fn publish(&mut self, link: &Link, reason: &str) {
        let health = self.monitor.health();
        if health == self.published {
            return;
        }
        let (from, to) = (self.published.as_str(), health.as_str());
        if health == Health::Failed {
            warn!(from, to, reason, "health changed");
        } else {
            info!(from, to, reason, "health changed");
        }
        self.published = health;
        link.publish(health);
    }

    fn absorb(&mut self, link: &Link) -> bool {
        let slept = self.sleep.poll();
        self.absorb_sample(link, slept)
    }

    fn absorb_sample(&mut self, link: &Link, slept: Option<Duration>) -> bool {
        let events = link.take();
        let abandon = self.apply_events(self.now(), events, slept);
        if slept.is_some() {
            self.publish(link, "sleep detected");
        }
        if events & NETWORK_CHANGED != 0 {
            self.publish(link, "network changed");
        }
        if events & WAKE != 0 {
            self.publish(link, "device woke up");
        }
        abandon
    }

    /// Run and publish one connectivity probe. `clocks` is sampled alongside
    /// probe completion so a simultaneous suspend invalidates even a ready result.
    async fn probe<F, C>(
        &mut self,
        link: &Link,
        stop_rx: &mut tokio::sync::watch::Receiver<bool>,
        timeout: Duration,
        probe: F,
        mut clocks: C,
    ) -> bool
    where
        F: Future<Output = Result<(), String>>,
        C: FnMut() -> Option<(Duration, Duration)>,
    {
        let began = Instant::now();
        let probe = tokio::time::timeout(timeout, probe);
        tokio::pin!(probe);
        let result = loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => return false,
                result = &mut probe => break Some(result),
                _ = link.notify.notified() => {}
                _ = tokio::time::sleep(SLEEP_CHECK) => {}
            }
            let slept = self.sleep.poll_sample(clocks());
            if self.absorb_sample(link, slept) {
                break None;
            }
        };
        let Some(result) = result else {
            return true;
        };

        // Completion can race a wake, network event, or suspend. Sample all three
        // before accepting the probe's verdict.
        let slept = self.sleep.poll_sample(clocks());
        let events = link.take();
        let elapsed_ms = began.elapsed().as_millis() as u64;
        let error = match result {
            Ok(Ok(())) => None,
            Ok(Err(error)) => Some(error),
            Err(_) => Some("timed out".to_owned()),
        };
        if let Some(error) = &error {
            warn!(%error, elapsed_ms, "connectivity probe failed");
        }
        let accepted = self.complete_probe(self.now(), events, slept, error.is_none());
        let reason = if slept.is_some() {
            "sleep detected"
        } else if events & NETWORK_CHANGED != 0 {
            "network changed"
        } else if events & WAKE != 0 {
            "device woke up"
        } else if error.is_none() {
            "probe succeeded"
        } else {
            "probe failed"
        };
        self.publish(link, reason);
        if let Some(Some(outage)) = accepted {
            info!(
                after_ms = outage.as_millis() as u64,
                "connectivity recovered"
            );
        }
        true
    }

    /// Apply deterministic clock and mailbox samples; true means stale probe.
    fn apply_events(&mut self, now: Duration, events: u8, slept: Option<Duration>) -> bool {
        let mut abandon = false;
        if let Some(slept) = slept {
            info!(slept_secs = slept.as_secs(), "device sleep detected");
            abandon |= self.monitor.slept(now);
        }
        if events & NETWORK_CHANGED != 0 {
            info!("network change event received");
            abandon |= self.monitor.network_changed(now);
        }
        if events & WAKE != 0 {
            info!("wake-up event received");
            abandon |= self.monitor.wake(now);
        }
        abandon
    }

    /// Apply final samples before the verdict. `None` means the probe was stale.
    fn complete_probe(
        &mut self,
        now: Duration,
        events: u8,
        slept: Option<Duration>,
        alive: bool,
    ) -> Option<Option<Duration>> {
        if self.apply_events(now, events, slept) {
            return None;
        }
        Some(self.monitor.on_probe(now, alive))
    }
}

/// `reset_tx` tells the bridge maintenance task that channels were closed.
/// Exits when `stop_rx` fires.
pub(crate) async fn run(
    tunnel: TorTunnel,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    registration: Registration,
    reset_tx: tokio::sync::watch::Sender<u64>,
) {
    let link = &registration.0;
    let mut state = State {
        monitor: Monitor::new(Duration::ZERO),
        sleep: SleepDetector::default(),
        started: Instant::now(),
        published: Health::Ok,
    };
    while !*stop_rx.borrow() {
        state.absorb(link);
        let now = state.now();
        match state.monitor.next_action(now) {
            Action::Wait(left) => {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => return,
                    _ = link.notify.notified() => {}
                    _ = tokio::time::sleep(left.min(SLEEP_CHECK)) => {}
                }
            }
            Action::Reset => {
                // DNS answers describe the network we may have left.
                bridge_probe::flush_dns_cache();
                // Before the channels close: a warm-up in flight may not publish them.
                super::super::rotation::WARM_GATE.invalidate();
                match tunnel.terminate_all_channels() {
                    Ok(()) => info!("channels reset"),
                    Err(error) => warn!(%error, "channel reset failed"),
                }
                reset_tx.send_modify(|count| *count += 1);
            }
            Action::Probe(timeout) => {
                if !state
                    .probe(
                        link,
                        &mut stop_rx,
                        timeout,
                        async {
                            tunnel
                                .connect(LIVE_PROBE_TARGET, LIVE_PROBE_PORT)
                                .await
                                .map(|_| ())
                                .map_err(|error| error.connect_kind())
                        },
                        super::sleep::clocks,
                    )
                    .await
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::link::{Link, NETWORK_CHANGED};
    use super::*;

    fn state() -> State {
        State {
            monitor: Monitor::new(Duration::ZERO),
            sleep: SleepDetector::default(),
            started: Instant::now(),
            published: Health::Ok,
        }
    }

    #[tokio::test]
    async fn simultaneous_ready_probe_and_suspend_keep_late_recovery_recovering() {
        for result in [Ok(()), Err("late failure".to_owned())] {
            let mut state = State {
                started: Instant::now() - Duration::from_secs(41),
                ..state()
            };
            let link = Link::for_test();
            state.monitor.network_changed(Duration::ZERO);
            assert_eq!(state.monitor.next_action(Duration::ZERO), Action::Reset);
            assert_eq!(state.monitor.on_probe(Duration::from_secs(20), false), None);
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(30)),
                Action::Probe(Duration::from_secs(10))
            );
            state.publish(&link, "test setup");
            assert_eq!(link.health(), Health::Recovering);

            // Establish the prior clock offset, then report a 60-second suspend
            // in the final sample consumed alongside the immediately-ready probe.
            assert_eq!(
                state
                    .sleep
                    .poll_sample(Some((Duration::from_secs(100), Duration::from_secs(100),))),
                None
            );
            let (_stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
            assert!(
                state
                    .probe(
                        &link,
                        &mut stop_rx,
                        Duration::from_secs(1),
                        async move { result },
                        || Some((Duration::from_secs(160), Duration::from_secs(100))),
                    )
                    .await
            );
            assert_eq!(link.health(), Health::Recovering);
            let now = state.now();
            assert_eq!(state.monitor.next_action(now), Action::Reset);
            assert_eq!(
                state.monitor.next_action(now),
                Action::Probe(super::super::health::PROBE_TIMEOUT)
            );
            assert_eq!(
                state.monitor.next_action(now + Duration::from_secs(30)),
                Action::Probe(Duration::from_secs(10))
            );
        }
    }

    #[test]
    fn final_invalidation_discards_late_success_and_failure() {
        for alive in [true, false] {
            let mut state = state();
            state.monitor.network_changed(Duration::ZERO);
            assert_eq!(state.monitor.next_action(Duration::ZERO), Action::Reset);
            assert!(state
                .complete_probe(Duration::from_secs(5), NETWORK_CHANGED, None, alive)
                .is_none());
            assert_eq!(state.monitor.health(), Health::Recovering);
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(5)),
                Action::Wait(Duration::from_secs(5))
            );
        }
    }

    #[test]
    fn suspend_during_wake_probe_invalidates_but_duplicate_wake_does_not() {
        let mut state = state();
        state.monitor.wake(Duration::ZERO);
        assert!(!state.monitor.wake(Duration::from_secs(1)));
        assert_eq!(
            state.complete_probe(
                Duration::from_secs(2),
                0,
                Some(Duration::from_secs(60)),
                true
            ),
            None
        );
        assert_eq!(
            state.monitor.next_action(Duration::from_secs(2)),
            Action::Probe(super::super::health::WAKE_PROBE_TIMEOUT)
        );
        assert_eq!(
            state.complete_probe(Duration::from_secs(3), 0, None, true),
            Some(Some(Duration::from_secs(3)))
        );
    }

    #[tokio::test]
    async fn second_suspend_invalidates_the_restarted_wake_probe() {
        let mut state = state();
        let link = Link::for_test();
        state.monitor.wake(Duration::ZERO);
        assert_eq!(
            state
                .sleep
                .poll_sample(Some((Duration::from_secs(100), Duration::from_secs(100)))),
            None
        );
        let (_stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

        for boottime in [Duration::from_secs(160), Duration::from_secs(221)] {
            assert!(
                state
                    .probe(
                        &link,
                        &mut stop_rx,
                        super::super::health::WAKE_PROBE_TIMEOUT,
                        async { Ok(()) },
                        move || Some((boottime, Duration::from_secs(100))),
                    )
                    .await
            );
            assert_eq!(state.monitor.health(), Health::Checking);
            assert_eq!(link.health(), Health::Checking);
            assert_eq!(
                state.monitor.next_action(state.now()),
                Action::Probe(super::super::health::WAKE_PROBE_TIMEOUT)
            );
        }

        assert!(
            state
                .probe(
                    &link,
                    &mut stop_rx,
                    super::super::health::WAKE_PROBE_TIMEOUT,
                    async { Ok(()) },
                    || Some((Duration::from_secs(221), Duration::from_secs(100))),
                )
                .await
        );
        assert_eq!(state.monitor.health(), Health::Ok);
        assert_eq!(link.health(), Health::Ok);
    }

    #[test]
    fn suspend_at_recovery_deadline_discards_probe_and_restarts_window() {
        for alive in [true, false] {
            let mut state = state();
            state.monitor.network_changed(Duration::ZERO);
            assert_eq!(state.monitor.next_action(Duration::ZERO), Action::Reset);
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(25)),
                Action::Probe(Duration::from_secs(15))
            );

            assert_eq!(
                state.complete_probe(
                    Duration::from_secs(39),
                    0,
                    Some(Duration::from_secs(60)),
                    alive
                ),
                None
            );
            assert_eq!(state.monitor.health(), Health::Recovering);
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(39)),
                Action::Reset
            );
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(39)),
                Action::Probe(Duration::from_secs(20))
            );
            assert_eq!(
                state.monitor.next_action(Duration::from_secs(69)),
                Action::Probe(Duration::from_secs(10))
            );
        }
    }
}
