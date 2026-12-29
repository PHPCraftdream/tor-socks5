//! Pure decision logic. `now` is any monotonic time, injected by the caller.

use std::time::Duration;

/// Probe cadence while healthy.
pub(super) const PERIODIC_INTERVAL: Duration = Duration::from_secs(45);
/// One probe: long enough for a slow but alive obfs4/webtunnel path.
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// First probe after a wake-up, where channels are likely dead.
pub(super) const WAKE_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// Pause between probes, so instant errors cannot decide anything.
pub(super) const RETRY_DELAY: Duration = Duration::from_secs(3);
/// After a reset: probes repeat this long before the verdict is `Failed`.
pub(super) const RECOVERY_WINDOW: Duration = Duration::from_secs(40);
/// No probe starts with less than this left in the window.
const MIN_PROBE: Duration = Duration::from_secs(10);
/// Shortest time between two resets.
pub(super) const MIN_RESET_GAP: Duration = Duration::from_secs(10);
/// Retry reset cadence once `Failed` and the app has not restarted the engine.
pub(super) const FAILED_RESET_COOLDOWN: Duration = Duration::from_secs(5 * 60);
/// Failed probes before a reset, when nothing but the probes points at trouble.
const PERIODIC_FAILURES: u32 = 3;
/// Resets one episode of network changes may cause.
const MAX_EPISODE_RESETS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    Ok,
    Checking,
    Recovering,
    Failed,
}

impl Health {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Health::Ok => "ok",
            Health::Checking => "checking",
            Health::Recovering => "recovering",
            Health::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    /// Close all channels now; the monitor counts it as done.
    Reset,
    /// Probe with this timeout and report through [`Monitor::on_probe`].
    Probe(Duration),
    Wait(Duration),
}

#[derive(Debug)]
pub(super) struct Monitor {
    health: Health,
    probe_at: Duration,
    failures: u32,
    threshold: u32,
    reset_due: bool,
    deadline: Option<Duration>,
    episode: Option<Duration>,
    last_reset: Option<Duration>,
    resets: u32,
}

impl Monitor {
    /// Starts healthy: the engine is `On` only after a live probe.
    pub(super) fn new(now: Duration) -> Self {
        Self {
            health: Health::Ok,
            probe_at: now + PERIODIC_INTERVAL,
            failures: 0,
            threshold: PERIODIC_FAILURES,
            reset_due: false,
            deadline: None,
            episode: None,
            last_reset: None,
            resets: 0,
        }
    }

    pub(super) fn health(&self) -> Health {
        self.health
    }

    fn begin_episode(&mut self, now: Duration) {
        self.episode = Some(now);
        self.resets = 0;
        self.failures = 0;
    }

    /// The device woke up. Returns whether a probe in flight must be dropped.
    pub(super) fn wake(&mut self, now: Duration) -> bool {
        match self.health {
            Health::Recovering => return false,
            Health::Checking if self.threshold == 1 => return false,
            Health::Checking => {}
            Health::Ok | Health::Failed => self.begin_episode(now),
        }
        self.health = Health::Checking;
        self.threshold = 1;
        self.probe_at = now;
        true
    }

    /// The engine saw its own suspend. A recovery it interrupted starts over:
    /// the channels rebuilt before the sleep are stale again. Returns as `wake`.
    pub(super) fn slept(&mut self, now: Duration) -> bool {
        if self.health == Health::Recovering {
            self.resets = 0;
            self.reset_due = true;
            return true;
        }
        // App wake notifications coalesce while the first wake probe is running,
        // but a measured suspend means that probe's channels are stale.
        if self.health == Health::Checking && self.threshold == 1 {
            self.probe_at = now;
            return true;
        }
        self.wake(now)
    }

    /// The default network changed. Returns whether a probe in flight must be dropped.
    pub(super) fn network_changed(&mut self, now: Duration) -> bool {
        if self.reset_due
            || (self.health == Health::Recovering && self.resets >= MAX_EPISODE_RESETS)
        {
            return false;
        }
        if matches!(self.health, Health::Ok | Health::Failed) {
            self.begin_episode(now);
        }
        self.reset_due = true;
        self.health = Health::Recovering;
        true
    }

    fn gap_left(&self, now: Duration) -> Option<Duration> {
        let ready = self.last_reset? + MIN_RESET_GAP;
        (now < ready).then(|| ready - now)
    }

    pub(super) fn next_action(&mut self, now: Duration) -> Action {
        if self.reset_due {
            if let Some(left) = self.gap_left(now) {
                return Action::Wait(left);
            }
            self.reset_due = false;
            self.last_reset = Some(now);
            self.resets += 1;
            self.deadline = Some(now + RECOVERY_WINDOW);
            self.probe_at = now;
            return Action::Reset;
        }
        if now < self.probe_at {
            return Action::Wait(self.probe_at - now);
        }
        Action::Probe(match (self.health, self.deadline) {
            (Health::Recovering, Some(deadline)) => {
                deadline.saturating_sub(now).clamp(MIN_PROBE, PROBE_TIMEOUT)
            }
            (Health::Checking, _) if self.threshold == 1 => WAKE_PROBE_TIMEOUT,
            _ => PROBE_TIMEOUT,
        })
    }

    /// Returns the outage length when this result ends one.
    pub(super) fn on_probe(&mut self, now: Duration, alive: bool) -> Option<Duration> {
        if alive {
            if self.reset_due {
                // That probe began before the network changed: ask again.
                self.reset_due = false;
                self.health = Health::Checking;
                self.threshold = 1;
                self.deadline = None;
                self.probe_at = now;
                return None;
            }
            let outage = self.episode.take().map(|start| now.saturating_sub(start));
            self.health = Health::Ok;
            self.deadline = None;
            self.failures = 0;
            self.resets = 0;
            self.probe_at = now + PERIODIC_INTERVAL;
            return outage;
        }
        if self.reset_due {
            return None;
        }
        self.probe_at = now + RETRY_DELAY;
        match self.health {
            Health::Ok => {
                self.begin_episode(now);
                self.health = Health::Checking;
                self.threshold = PERIODIC_FAILURES;
                self.failures = 1;
            }
            Health::Checking => {
                self.failures += 1;
                if self.failures >= self.threshold {
                    self.reset_due = true;
                    self.health = Health::Recovering;
                }
            }
            Health::Recovering => {
                if self
                    .deadline
                    .is_none_or(|deadline| now + RETRY_DELAY + MIN_PROBE > deadline)
                {
                    self.health = Health::Failed;
                    self.deadline = None;
                    self.probe_at = now + PERIODIC_INTERVAL;
                }
            }
            Health::Failed => {
                self.probe_at = now + PERIODIC_INTERVAL;
                if self
                    .last_reset
                    .is_none_or(|last| now.saturating_sub(last) >= FAILED_RESET_COOLDOWN)
                {
                    self.reset_due = true;
                    self.resets = 0;
                    self.health = Health::Recovering;
                }
            }
        }
        None
    }
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;
