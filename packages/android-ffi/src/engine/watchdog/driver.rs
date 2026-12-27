//! Runs [`Monitor`] against the live tunnel.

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

    /// Feed pending events and suspends in; `true` drops a probe in flight.
    fn absorb(&mut self, link: &Link) -> bool {
        let slept = self.sleep.poll();
        let events = link.take();
        let now = self.now();
        let mut abandon = false;
        if let Some(slept) = slept {
            info!(slept_secs = slept.as_secs(), "device sleep detected");
            abandon |= self.monitor.slept(now);
            self.publish(link, "sleep detected");
        }
        if events & NETWORK_CHANGED != 0 {
            info!("network change event received");
            abandon |= self.monitor.network_changed(now);
            self.publish(link, "network changed");
        }
        if events & WAKE != 0 {
            info!("wake-up event received");
            abandon |= self.monitor.wake(now);
            self.publish(link, "device woke up");
        }
        abandon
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
                match tunnel.terminate_all_channels() {
                    Ok(()) => info!("channels reset"),
                    Err(error) => warn!(%error, "channel reset failed"),
                }
                reset_tx.send_modify(|count| *count += 1);
            }
            Action::Probe(timeout) => {
                let began = Instant::now();
                let probe = tokio::time::timeout(
                    timeout,
                    tunnel.connect(LIVE_PROBE_TARGET, LIVE_PROBE_PORT),
                );
                tokio::pin!(probe);
                let result = loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => return,
                        result = &mut probe => break Some(result),
                        _ = link.notify.notified() => {}
                        _ = tokio::time::sleep(SLEEP_CHECK) => {}
                    }
                    if state.absorb(link) {
                        break None;
                    }
                };
                let Some(result) = result else {
                    continue;
                };
                let elapsed_ms = began.elapsed().as_millis() as u64;
                // Only arti's error kind: the full text names the destination.
                let error = match &result {
                    Ok(Ok(_)) => None,
                    Ok(Err(error)) => Some(error.connect_kind()),
                    Err(_) => Some("timed out".to_owned()),
                };
                if let Some(error) = &error {
                    warn!(%error, elapsed_ms, "connectivity probe failed");
                }
                let now = state.now();
                if let Some(outage) = state.monitor.on_probe(now, error.is_none()) {
                    info!(
                        after_ms = outage.as_millis() as u64,
                        "connectivity recovered"
                    );
                }
                let reason = if error.is_none() {
                    "probe succeeded"
                } else {
                    "probe failed"
                };
                state.publish(link, reason);
            }
        }
    }
}
