//! Public status of the stale-channel watchdog.
//!
//! The snapshot travels on a bounded `tokio::sync::watch` channel: latest
//! snapshot wins and history is dropped (R4), so a slow reader always sees
//! the most recent state without accumulating memory. The channel is owned
//! by the spawned task and handed out via [`WatchdogRun`] (R1: no global
//! state). Paired with `TorHealth`: the counters on `TorHandle` answer "is
//! Tor succeeding", [`WatchdogStatus`] answers "what did the watchdog do
//! about it".

/// Outcome of the watchdog's most recent heal (terminate all channels and
/// verify reconnection), for embedding hosts that cannot read tracing logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HealOutcome {
    /// Channels were terminated and the client reconnected within the
    /// verify budget.
    Healed,
    /// Channels were terminated but the client did not reconnect within
    /// the verify budget; the watchdog applies cooldown/backoff.
    StillUnhealthy,
    /// Terminating channels failed before any channel was touched; the
    /// field carries the formatted error chain.
    TerminateFailed(String),
    /// Channels were terminated, but recovery could not be verified: the
    /// handle retains no last-success target in production (no canary), so
    /// no connect was attempted after the reset and there is **no
    /// evidence** the client actually reconnected. This is deliberately
    /// distinct from [`HealOutcome::Healed`]: it must not clear failure
    /// backoff or read as recovery to embedding hosts.
    Unverified,
}

/// Snapshot of the stale-channel watchdog's own state, published after
/// every check tick and heal on the `watch` channel inside [`WatchdogRun`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WatchdogStatus {
    /// Checks this watchdog has started since spawn (one per configured
    /// `check_interval_secs`; `0` until the first interval elapsed).
    pub checks_started: u64,
    /// Consecutive failed heal attempts; drives the extended cooldown. An
    /// [`HealOutcome::Unverified`] heal with no subsequent successful
    /// connect before the next eligible tick counts as a failure and
    /// engages the extended cooldown; a fresh successful connect observed
    /// on the hot path clears the counter.
    pub consecutive_failures: u32,
    /// The most recent performed heal, `None` before the first one.
    pub last_heal: Option<HealOutcome>,
}

/// What a spawned stale-channel watchdog hands back to its owner: the task
/// to join at shutdown (cancel the token first) and the status channel to
/// read while it runs.
pub struct WatchdogRun {
    /// Join handle of the watchdog task; it ends shortly after the token is cancelled.
    pub join: tokio::task::JoinHandle<()>,
    /// Latest status snapshot (`tokio::sync::watch`: history is dropped).
    pub status: tokio::sync::watch::Receiver<WatchdogStatus>,
}

impl From<&super::runtime::HealResult> for HealOutcome {
    fn from(result: &super::runtime::HealResult) -> Self {
        match result {
            super::runtime::HealResult::Healed => HealOutcome::Healed,
            super::runtime::HealResult::StillUnhealthy => HealOutcome::StillUnhealthy,
            super::runtime::HealResult::TerminateFailed(e) => {
                HealOutcome::TerminateFailed(format!("{e:#}"))
            }
            super::runtime::HealResult::Unverified => HealOutcome::Unverified,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heal_outcome_from_healed() {
        assert_eq!(
            HealOutcome::from(&super::super::runtime::HealResult::Healed),
            HealOutcome::Healed
        );
    }

    #[test]
    fn heal_outcome_from_still_unhealthy() {
        assert_eq!(
            HealOutcome::from(&super::super::runtime::HealResult::StillUnhealthy),
            HealOutcome::StillUnhealthy
        );
    }

    #[test]
    fn heal_outcome_from_terminate_failed_carries_error_chain() {
        let err = anyhow::anyhow!("outer").context("inner");
        let outcome = HealOutcome::from(&super::super::runtime::HealResult::TerminateFailed(err));
        assert_eq!(
            outcome,
            HealOutcome::TerminateFailed("inner: outer".to_owned())
        );
    }

    #[test]
    fn heal_outcome_from_unverified_is_not_healed() {
        assert_eq!(
            HealOutcome::from(&super::super::runtime::HealResult::Unverified),
            HealOutcome::Unverified
        );
        assert_ne!(HealOutcome::Unverified, HealOutcome::Healed);
    }

    #[test]
    fn default_snapshot_is_quiescent() {
        let status = WatchdogStatus::default();
        assert_eq!(status.checks_started, 0);
        assert_eq!(status.consecutive_failures, 0);
        assert_eq!(status.last_heal, None);
    }
}
