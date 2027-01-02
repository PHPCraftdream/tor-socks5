use super::*;
#[cfg(not(any(test, feature = "test-seams")))]
use crate::bridge_maintenance::seam_site::Site;
#[cfg(any(test, feature = "test-seams"))]
use crate::test_seams::Site;

/// Minimum number of `TorTunnel::connect` attempts observed within a single
/// tick before "attempts are still coming" (trigger condition 2) is treated
/// as a real signal rather than noise.
pub(super) const MIN_ATTEMPTS_TO_TRIGGER: u64 = 3;

/// Once this many heal attempts fail in a row (or an `Unverified` heal is
/// not followed by a successful connect), the cooldown is raised to at least
/// [`EXTENDED_REBUILD_COOLDOWN`].
pub(super) const CONSECUTIVE_FAILURES_BEFORE_BACKOFF: u32 = 3;

/// Minimum cooldown once the consecutive failure threshold is reached.
pub(super) const EXTENDED_REBUILD_COOLDOWN: Duration = Duration::from_secs(30 * 60);

/// How many consecutive ticks must pass with all three trigger conditions
/// (stale success, fresh attempts, alive bridges) satisfied but the
/// signature gate ([`should_decline_rebuild`]) declining, before the gate
/// is overridden and the heal proceeds despite the declined signature.
/// Two ticks at the default `check_interval_secs = 45` is ~90+ seconds of
/// *proven* total outage: attempts kept coming, bridges were alive, and no
/// circuit succeeded — the exact production signature (7 consecutive
/// declined ticks at `established=0`, docs/plans/2026-08-28-stability-plan.md
/// §1) the gate was never meant to block forever. The July incident's
/// 8-attempts-in-218s trigger cannot reach this: it fails
/// [`MIN_ATTEMPTS_TO_TRIGGER`] on a single tick, let alone two in a row.
pub(super) const GATED_TICKS_BEFORE_OVERRIDE: u32 = 2;

/// Cooldown that will gate the *next* heal attempt after `consecutive_failures`
/// failed attempts. Pure helper so the loop's failure branches log the
/// cooldown that will actually apply, without duplicating the threshold.
pub(super) fn next_cooldown(consecutive_failures: u32, normal: Duration) -> Duration {
    if consecutive_failures >= CONSECUTIVE_FAILURES_BEFORE_BACKOFF {
        normal.max(EXTENDED_REBUILD_COOLDOWN)
    } else {
        normal
    }
}

/// Failure counts observed in one watchdog tick window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct WindowFailures {
    pub(super) remote_timeout: u64,
    pub(super) access_failed: u64,
    pub(super) net_timeout: u64,
    pub(super) no_path: u64,
    pub(super) post_proxy: u64,
}

/// What the signature gate decided for a window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GateDecision {
    Allow,
    DeclineTor,
    DeclineNonTor,
}

/// Decide whether a heal window may proceed. Pure: no side effects.
///
/// Only a window in which `TorNetworkTimeout` outnumbers every other class,
/// or one with no classified failure at all, may heal. A declined window
/// dominated by failures that are not about Tor's channels (`NoPath`,
/// post-proxy) does not count towards the total-outage override.
pub(super) fn evaluate_gate(f: WindowFailures) -> GateDecision {
    let tor_side = f.remote_timeout.saturating_add(f.access_failed);
    let not_channels = f.no_path.saturating_add(f.post_proxy);
    let others = [f.remote_timeout, f.access_failed, f.no_path, f.post_proxy];
    if f.net_timeout > 0 && others.iter().all(|&count| f.net_timeout > count) {
        GateDecision::Allow
    } else if not_channels > 0 && not_channels >= tor_side {
        GateDecision::DeclineNonTor
    } else if tor_side > 0 {
        GateDecision::DeclineTor
    } else {
        GateDecision::Allow
    }
}

/// [`evaluate_gate`] over the Tor classes alone, as the unit tests state it.
#[cfg(test)]
pub(super) fn should_decline_rebuild(
    new_remote_timeout: u64,
    new_access_failed: u64,
    new_net_timeout: u64,
) -> bool {
    evaluate_gate(WindowFailures {
        remote_timeout: new_remote_timeout,
        access_failed: new_access_failed,
        net_timeout: new_net_timeout,
        no_path: 0,
        post_proxy: 0,
    }) != GateDecision::Allow
}

/// Settle a pending `Unverified` heal: count it as failed only when the
/// success generation has not advanced since the heal; always clears the
/// pending marker.
pub(super) fn settle_unverified_heal(
    pending_gen: &mut Option<u64>,
    current_gen: u64,
    consecutive_failures: &mut u32,
) -> bool {
    let Some(gen) = *pending_gen else {
        return false;
    };
    *pending_gen = None;
    if current_gen == gen {
        *consecutive_failures = consecutive_failures.saturating_add(1);
        true
    } else {
        false
    }
}

/// Whether enough consecutive gate-declined ticks have accumulated to
/// override the signature gate (see [`GATED_TICKS_BEFORE_OVERRIDE`] and
/// `step_gated_ticks`). The counter counts ticks in a row where the gate
/// DECLINED while trigger conditions 1-3 held; it is reset only by a
/// successful `TorTunnel::connect` (`reset_gated_ticks_on_success`) or by
/// an actually-performed heal of any outcome. Pure: no side effects.
pub(super) fn should_override_decline(gated_ticks: u32) -> bool {
    gated_ticks >= GATED_TICKS_BEFORE_OVERRIDE
}

/// Advance the gate-escalation counter for one tick: a declined gate
/// increments the consecutive-declined-ticks counter; a tick where the
/// gate passes neither increments nor resets it (the counter simply stays
/// put and keeps counting from where it was on the next declined tick).
pub(super) fn step_gated_ticks(gated_ticks: u32, gate_declined: bool) -> u32 {
    if gate_declined {
        gated_ticks.saturating_add(1)
    } else {
        gated_ticks
    }
}

/// Reset the gate-escalation counter when a successful `TorTunnel::connect`
/// happened since the previous tick (`last_success` moved) — the outage was
/// demonstrably interrupted, so the escalation restarts from zero. A tick
/// without a new success leaves the counter untouched.
pub(super) fn reset_gated_ticks_on_success(gated_ticks: u32, success_since_prev_tick: bool) -> u32 {
    if success_since_prev_tick {
        0
    } else {
        gated_ticks
    }
}

/// Decide whether the current bridge's circuit-layer health has degraded
/// enough — relative to the healthiest configured alternative — that arti's
/// guard manager should be nudged away from it.
///
/// This is the predicate behind the soft-failover watchdog (see
/// [`spawn_bridge_failover_watchdog`]): unlike [`should_decline_rebuild`],
/// which gates a channel *reset* against the same guards, this gates a
/// signal that actively pushes arti toward a *different* bridge — a much
/// more consequential action, so the bar is deliberately two-part:
///
/// 1. `current_circuit_fails >= threshold` — the current bridge must have
///    crossed an absolute degradation threshold on its own. A single stray
///    failure (or even two) must not arm this; `threshold` is the same
///    "how many consecutive circuit-layer failures constitute real
///    degradation" judgment `bridges.max_circuit_fails` already makes for
///    outright pruning, just set lower (see `WatchdogConfig::
///    failover_min_circuit_fails`'s doc comment for why a lower bar is
///    appropriate here).
/// 2. `current_circuit_fails - best_alternative_circuit_fails >= min_margin`
///    — the *best available alternative* must be meaningfully healthier,
///    not just "not worse". Without this, two bridges with near-identical,
///    both-mediocre health would ping-pong a signal back and forth every
///    tick as their counters see-saw by one.
///
/// Both conditions must hold; either one failing declines to signal.
/// Saturating subtraction: if the alternative is not actually healthier
/// (`best_alternative_circuit_fails >= current_circuit_fails`), the
/// subtraction saturates to `0`, which is `< min_margin` for any
/// `min_margin > 0` — so "alternative is not better than current" always
/// declines, without a separate comparison needed.
pub(super) fn should_signal_failover(
    current_circuit_fails: u32,
    best_alternative_circuit_fails: u32,
    threshold: u32,
    min_margin: u32,
) -> bool {
    if current_circuit_fails < threshold {
        return false;
    }
    let margin = current_circuit_fails.saturating_sub(best_alternative_circuit_fails);
    margin >= min_margin
}

/// Maximum number of guard-failure signals this process will send for any
/// single bridge over its entire lifetime. Production showed the
/// failover task signalling the same ~10 bridges every ~5 minutes for a
/// whole run (7-12 signals each) with no rehabilitation path — a bridge
/// pushed out of rotation cannot reset its `circuit_fails` (reset only
/// happens on a successful circuit), so after cooldown expiry it gets
/// signalled again forever. The budget turns that metronome into a rare
/// correction: either the bridge recovers via Phase 2 verification /
/// pruning, or arti handles it, or we stop punishing it (see
/// docs/plans/2026-08-28-stability-plan.md §1b, principle "every actuator
/// gets a budget and backoff").
pub(super) const MAX_SIGNALS_PER_BRIDGE: u32 = 3;

/// Per-bridge failover-signal bookkeeping, keyed by the bridge's canonical
/// string form (the same key `last_signalled` used before this became a
/// struct).
#[derive(Default)]
pub(super) struct SignalRecord {
    /// When this bridge was last successfully signalled, for the
    /// per-bridge cooldown. `None` = never signalled.
    pub(super) last: Option<Instant>,
    /// How many signals were successfully sent for this bridge so far.
    /// Budget: never exceeds [`MAX_SIGNALS_PER_BRIDGE`].
    pub(super) count: u32,
    /// Whether the one-time "giving up on signalling" INFO has already
    /// been logged for this bridge — without the flag the budget
    /// exhaustion would either stay silent forever or re-log every tick.
    pub(super) exhausted_logged: bool,
}

/// Whether a bridge's circuit-layer evidence was produced by the CURRENT
/// process run: the observation must exist and be strictly newer than the
/// moment the failover task started. Evidence inherited from a previous
/// run (the store can be days old — production fired its first signal
/// volley 45 seconds after boot on `cobs` from three days earlier) must
/// not arm a guard-failure signal against a freshly bootstrapped client.
/// `None` (bridge unknown to the store, or a legacy store line without a
/// `cobs=` timestamp, which parses as the Unix epoch) compares as stale.
pub(super) fn evidence_is_fresh(cobs: Option<OffsetDateTime>, task_start: OffsetDateTime) -> bool {
    cobs.is_some_and(|cobs| cobs > task_start)
}

/// Whether the per-bridge signal budget still has room for one more
/// signal.
pub(super) fn signal_budget_available(signals_sent: u32) -> bool {
    signals_sent < MAX_SIGNALS_PER_BRIDGE
}

/// Spawn the soft-failover watchdog, returning its join handle for the shutdown join.
///
/// There is no public arti API to ask "which bridge is currently the
/// primary guard" (an architectural limitation of `arti-client`/
/// `tor-guardmgr` 0.43, not something this task works around) — so instead
/// this treats **every configured bridge's own circuit-layer health**
/// (already tracked in [`BridgeStore`] via the same observation pipeline
/// `bridge_warmer.rs` ranks candidates with) as the proxy signal: a bridge
/// that is actually carrying — and failing — traffic accumulates
/// `circuit_fails` through the existing `GuardObservabilityLayer` pipeline
/// (see `arti_observability.rs`), rate-limited to one bump per
/// `bridges.circuit_observation_window_mins` the same way pruning already
/// is.
///
/// Every `check_interval` the task re-reads the configured bridges and
/// their health, and for each bridge whose `circuit_fails` has crossed
/// [`WatchdogConfig::failover_min_circuit_fails`] checks
/// [`should_signal_failover`] against the healthiest remaining alternative
/// (via [`crate::bridge_rank::select_top_n`]'s ranking, excluding the
/// degraded bridge itself). When it returns `true`, calls
/// [`arti_wrapper::TorTunnel::signal_bridge_failure`] for the degraded
/// bridge — arti's own prop271 guard-state machine decides what to do next
/// (there is no swap performed here). A per-bridge cooldown
/// (`failover_signal_cooldown_secs`) prevents re-signalling the same bridge
/// every tick while it hovers at/above the threshold.
///
/// Two further constraints bound the signaler (see
/// docs/plans/2026-08-28-stability-plan.md §1b):
/// - **Freshness**: a signal is only armed when the bridge's circuit-layer
///   evidence (`Health::cobs`) is strictly newer than this task's start —
///   observations inherited from a previous run must not push a guard
///   decision against a freshly bootstrapped client (see
///   `evidence_is_fresh`).
/// - **Budget**: at most [`MAX_SIGNALS_PER_BRIDGE`] signals per bridge per
///   process; once exhausted, a one-time INFO is logged and the bridge is
///   never signalled again by this task.
///
/// A `check_interval_secs == 0` (or `enabled == false`) config disables
/// this the same way it disables [`spawn_tor_watchdog`] — the two share one
/// `[watchdog]` config section and one interval, since both read the same
/// health data on the same cadence.
///
/// Shutdown: the `token` is selected against before every tick and against
/// each in-flight network stage (`tunnel()`/`heal`), so cancellation cuts a
/// hung stage off promptly; the caller joins the handle before closing the
/// bridge-store writer.
pub fn spawn_bridge_failover_watchdog(
    handle: TorHandle,
    config_path: PathBuf,
    cfg: WatchdogConfig,
    token: CancellationToken,
) -> Option<tokio::task::JoinHandle<()>> {
    #[cfg(any(test, feature = "test-seams"))]
    crate::test_seams::forbid_producer("failover");
    if !cfg.enabled || cfg.check_interval_secs == 0 {
        info!("bridge soft-failover watchdog disabled");
        return None;
    }

    let interval = Duration::from_secs(cfg.check_interval_secs);
    let signal_cooldown = Duration::from_secs(cfg.failover_signal_cooldown_secs);

    info!(
        check_secs = cfg.check_interval_secs,
        min_circuit_fails = cfg.failover_min_circuit_fails,
        min_margin = cfg.failover_min_margin,
        signal_cooldown_secs = cfg.failover_signal_cooldown_secs,
        "bridge soft-failover watchdog armed"
    );

    Some(tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await; // consume the immediate first tick

        // Per-bridge last-signalled time and signal budget, keyed by the
        // bridge's canonical string form (`BridgeLine` has no `Eq`/`Hash`
        // impl of its own). Rate-limits re-signalling the same degraded
        // bridge every tick — mirrors `rebuild_cooldown_secs`'s role for
        // channel termination — and caps the total signals per bridge for
        // the process's whole lifetime (see [`SignalRecord`]).
        let mut signalled: HashMap<String, SignalRecord> = HashMap::new();

        // Freshness anchor: circuit-layer observations older than this moment
        // are inherited from a previous run and never arm a signal (see
        // `evidence_is_fresh`).
        let task_start = OffsetDateTime::now_utc();

        loop {
            tokio::select! {
                biased;
                _ = token.cancelled() => break,
                _ = ticker.tick() => {},
            }

            let tor = tokio::select! {
                biased;
                _ = token.cancelled() => break,
                tor = handle.tunnel() => tor,
            };
            let Some(tor) = tor else {
                // Slot drained (shutdown in progress) — nothing to signal.
                continue;
            };

            let Some(cfg) = load_watchdog_config_off_worker(&config_path).await else {
                continue;
            };

            let active = handle.active_bridges();
            let candidates: Vec<_> = candidates_with_health(&cfg, config_path.as_path())
                .await
                .into_iter()
                .filter(|(bridge, _)| active.contains(bridge))
                .collect();
            if candidates.len() < 2 {
                // Need at least one degraded bridge and one alternative.
                continue;
            }

            for (idx, (bridge, health)) in candidates.iter().enumerate() {
                if health.circuit_fails < cfg.watchdog.failover_min_circuit_fails {
                    continue;
                }

                if !evidence_is_fresh(health.cobs, task_start) {
                    log_bridge_event(bridge, BridgeLogEvent::StaleEvidence);
                    continue;
                }

                let alternatives: Vec<(BridgeLine, Health)> = candidates
                    .iter()
                    .enumerate()
                    .filter(|(other_idx, _)| *other_idx != idx)
                    .map(|(_, c)| c.clone())
                    .collect();
                let Some(best) = healthiest(&alternatives) else {
                    continue;
                };

                if !should_signal_failover(
                    health.circuit_fails,
                    best.circuit_fails,
                    cfg.watchdog.failover_min_circuit_fails,
                    cfg.watchdog.failover_min_margin,
                ) {
                    continue;
                }

                let record = signalled.entry(bridge.to_string()).or_default();
                if let Some(last) = record.last {
                    if last.elapsed() < signal_cooldown {
                        continue;
                    }
                }
                if !signal_budget_available(record.count) {
                    if !record.exhausted_logged {
                        log_bridge_event(
                            bridge,
                            BridgeLogEvent::SignalBudgetExhausted(record.count as u64),
                        );
                        record.exhausted_logged = true;
                    }
                    continue;
                }

                log_bridge_event(
                    bridge,
                    BridgeLogEvent::Degraded {
                        circuit_fails: health.circuit_fails,
                        alternative_fails: best.circuit_fails,
                    },
                );
                match tor.signal_bridge_failure(bridge, arti_wrapper::ExternalActivity::DirCache) {
                    Ok(()) => {
                        record.last = Some(Instant::now());
                        record.count += 1;
                    }
                    Err(_error) => {
                        log_bridge_event(bridge, BridgeLogEvent::SignalFailed);
                    }
                }
            }
        }
    }))
}

/// The healthiest single candidate among `candidates`, per the same
/// ranking [`crate::bridge_rank::select_top_n`] uses (TCP-unreachable
/// bridges excluded, then ascending `circuit_fails`, ties broken by
/// descending `ok_count`). Returns the winning [`Health`] only — the
/// soft-failover check only needs the alternative's health, not its
/// identity.
pub(super) fn healthiest(candidates: &[(BridgeLine, Health)]) -> Option<Health> {
    crate::bridge_rank::select_top_n(candidates, 1)
        .into_iter()
        .next()
        .and_then(|winner| {
            candidates
                .iter()
                .find(|(b, _)| b.to_string() == winner.to_string())
                .map(|(_, h)| *h)
        })
}

/// Spawn the stale-channel watchdog. Returns `None` when disabled (same
/// `enabled`/`check_interval_secs` switches and log as before); otherwise a
/// [`WatchdogRun`] pairing the shutdown join handle with the status channel
/// (`tokio::sync::watch`, latest snapshot wins) — so embedding hosts can
/// observe checks and heal outcomes without reading tracing logs.
///
/// Every `check_interval` the task evaluates four trigger conditions (stale
/// success, fresh attempts, alive bridges, and a failure-signature gate —
/// see [`should_decline_rebuild`]) and, if all hold and the cooldown has
/// elapsed, calls [`heal`] to terminate the live client's channels in place
/// and verify it reconnects. A `check_interval_secs == 0` (or
/// `enabled == false`) config disables it.
///
/// Mirrors the shape of `spawn_bridge_maintenance` so the two background
/// loops share a house style (gentle, interval-based, logs-only
/// on failure; each returns its join handle so shutdown can join it after
/// cancellation).
///
/// Shutdown: the `token` is selected against before every tick and against
/// each in-flight network stage (`tunnel()`/`heal`), so cancellation cuts a
/// hung stage off promptly; the caller joins the handle before closing the
/// bridge-store writer.
pub fn spawn_tor_watchdog(
    handle: TorHandle,
    config_path: PathBuf,
    cfg: WatchdogConfig,
    token: CancellationToken,
) -> Option<WatchdogRun> {
    #[cfg(any(test, feature = "test-seams"))]
    crate::test_seams::forbid_producer("watchdog");
    if !cfg.enabled || cfg.check_interval_secs == 0 {
        info!("tor stale-channel watchdog disabled");
        return None;
    }

    let (status_tx, status_rx) = tokio::sync::watch::channel(WatchdogStatus::default());
    let interval = Duration::from_secs(cfg.check_interval_secs);
    let stale = Duration::from_secs(cfg.stale_after_secs);
    let cooldown = Duration::from_secs(cfg.rebuild_cooldown_secs);
    let started = tokio::time::Instant::now();

    info!(
        check_secs = cfg.check_interval_secs,
        stale_secs = cfg.stale_after_secs,
        cooldown_secs = cfg.rebuild_cooldown_secs,
        "tor stale-channel watchdog armed"
    );

    Some(WatchdogRun {
        join: tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await; // consume the immediate first tick

            let mut prev_attempts = handle.health().attempt_count();
            let mut cursor = 0;
            let mut prev_generation = handle.health().success_snapshot().generation;
            // Consecutive ticks during which conditions 1-3 held but the signature
            // gate declined the heal (see `step_gated_ticks` /
            // `should_override_decline`). Reset by any success or any performed heal.
            let mut gated_ticks: u32 = 0;
            // Baselines for the signature gate (see `should_decline_rebuild`):
            // same delta-between-ticks convention as `prev_attempts` above, one
            // per classified failure kind.
            let mut prev_remote_timeout = handle.health().remote_timeout_count();
            let mut prev_access_failed = handle.health().access_failed_count();
            let mut prev_net_timeout = handle.health().net_timeout_count();
            let mut prev_no_path = handle.health().no_path_count();
            let mut prev_post_proxy = handle.health().post_proxy_count();
            let mut unverified_heal_gen: Option<u64> = None;
            let mut last_rebuild: Option<tokio::time::Instant> = None;
            // Consecutive failed heal attempts (post-termination reconnect
            // verification timed out or never succeeded). Once it crosses
            // [`CONSECUTIVE_FAILURES_BEFORE_BACKOFF`] the cooldown stretches to
            // [`EXTENDED_REBUILD_COOLDOWN`] so a fully-blocked network is not
            // hammered. Reset to 0 on the first successful heal.
            let mut consecutive_failures: u32 = 0;
            // Checks started since spawn — published on the status watch channel
            // after every tick so an embedding host can see liveness.
            let mut checks_started: u64 = 0;

            loop {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    _ = ticker.tick() => {},
                }

                checks_started += 1;

                let health = handle.health();
                let last_success = health.success_snapshot();
                // Any successful connect since the previous tick restarts the gate
                // escalation — even if this tick exits early below, the outage was
                // demonstrably interrupted.
                let success_since_prev_tick = last_success.generation != prev_generation;
                gated_ticks = reset_gated_ticks_on_success(gated_ticks, success_since_prev_tick);
                prev_generation = last_success.generation;
                // A fresh successful connect observed on the hot path is real
                // evidence of recovery — the only thing besides a verified
                // (canary-checked) heal that may clear the backoff counter.
                // An Unverified heal below deliberately does NOT reset it:
                // production retains no canary target, so a "reconnected"
                // claim cannot be checked and must not read as recovery.
                if success_since_prev_tick && consecutive_failures > 0 {
                    info!(
                        prior_consecutive_failures = consecutive_failures,
                        "fresh successful connect observed — resetting heal \
                         backoff on actual evidence"
                    );
                    consecutive_failures = 0;
                }
                {
                    let mut snapshot = status_tx.borrow().clone();
                    snapshot.checks_started = checks_started;
                    // Publish the counter on every tick too, so an
                    // evidence-based reset (above) is visible without
                    // waiting for the next heal.
                    snapshot.consecutive_failures = consecutive_failures;
                    status_tx.send_replace(snapshot);
                }
                let attempts = health.attempt_count();
                let new_attempts = attempts.saturating_sub(prev_attempts);
                prev_attempts = attempts;

                let remote_timeout = health.remote_timeout_count();
                let new_remote_timeout = remote_timeout.saturating_sub(prev_remote_timeout);
                prev_remote_timeout = remote_timeout;

                let access_failed = health.access_failed_count();
                let new_access_failed = access_failed.saturating_sub(prev_access_failed);
                prev_access_failed = access_failed;

                let net_timeout = health.net_timeout_count();
                let new_net_timeout = net_timeout.saturating_sub(prev_net_timeout);
                prev_net_timeout = net_timeout;

                let no_path = health.no_path_count();
                let new_no_path = no_path.saturating_sub(prev_no_path);
                prev_no_path = no_path;

                let post_proxy = health.post_proxy_count();
                let new_post_proxy = post_proxy.saturating_sub(prev_post_proxy);
                prev_post_proxy = post_proxy;

                let window = WindowFailures {
                    remote_timeout: new_remote_timeout,
                    access_failed: new_access_failed,
                    net_timeout: new_net_timeout,
                    no_path: new_no_path,
                    post_proxy: new_post_proxy,
                };

                let since_anchor = readiness::success_age(started, last_success.instant);
                if since_anchor < stale {
                    continue;
                }
                // Condition 2: attempts were made in this tick — silence here
                // means "no traffic", not "circuits failing". Requires at least
                // MIN_ATTEMPTS_TO_TRIGGER rather than just "> 0" — see that
                // constant's doc comment for why 3 and not 0/1.
                if new_attempts < MIN_ATTEMPTS_TO_TRIGGER {
                    continue;
                }
                let effective_cooldown = next_cooldown(consecutive_failures, cooldown);
                if last_rebuild.is_some_and(|last| last.elapsed() < effective_cooldown) {
                    continue;
                }
                if settle_unverified_heal(
                    &mut unverified_heal_gen,
                    last_success.generation,
                    &mut consecutive_failures,
                ) {
                    let settled_cooldown = next_cooldown(consecutive_failures, cooldown);
                    if settled_cooldown > effective_cooldown {
                        // Start the longer cooldown when the failure is confirmed.
                        last_rebuild = Some(tokio::time::Instant::now());
                    }
                    warn!(
                        consecutive_failures,
                        threshold = CONSECUTIVE_FAILURES_BEFORE_BACKOFF,
                        next_cooldown_secs = settled_cooldown.as_secs(),
                        "tor stale-channel watchdog: previous unverified heal was not followed by a \
                         successful connect — counting as failed"
                    );
                    if last_rebuild.is_some_and(|last| last.elapsed() < settled_cooldown) {
                        let mut snapshot = status_tx.borrow().clone();
                        snapshot.checks_started = checks_started;
                        snapshot.consecutive_failures = consecutive_failures;
                        status_tx.send_replace(snapshot);
                        continue;
                    }
                }
                let tor = tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    tor = handle.tunnel() => tor,
                };
                let Some(tor) = tor else {
                    continue;
                };
                let active = handle.active_bridges();
                let alive = match readiness::check(
                    &tor,
                    &active,
                    &config_path,
                    &mut cursor,
                    &token,
                    #[cfg(test)]
                    health.pending_pre.get(),
                )
                .await
                {
                    readiness::Outcome::Ready(n) => n,
                    readiness::Outcome::Cancelled => break,
                    readiness::Outcome::UnsupportedPtOnly => {
                        warn!("watchdog: pre readiness unsupported for PT-only bridges; skipping heal");
                        continue;
                    }
                    readiness::Outcome::NotReady => continue,
                };
                // Condition 4 (signature gate): see `evaluate_gate`. Non-channel
                // failures decline without arming the total-outage override;
                // Tor-side failures decline until `GATED_TICKS_BEFORE_OVERRIDE`.
                match evaluate_gate(window) {
                    GateDecision::Allow => {}
                    GateDecision::DeclineNonTor => {
                        warn!(
                            new_no_path = window.no_path,
                            new_post_proxy = window.post_proxy,
                            new_remote_timeout = window.remote_timeout,
                            new_access_failed = window.access_failed,
                            new_net_timeout = window.net_timeout,
                            "declining channel termination: failures in this window are \
                             non-channel failures (NoPath/post-proxy), not TorNetworkTimeout"
                        );
                        continue;
                    }
                    GateDecision::DeclineTor => {
                        gated_ticks = step_gated_ticks(gated_ticks, true);
                        if should_override_decline(gated_ticks) {
                            warn!(
                                gated_ticks,
                                new_remote_timeout = window.remote_timeout,
                                new_access_failed = window.access_failed,
                                new_net_timeout = window.net_timeout,
                                "signature override: total outage persists — healing despite a \
                                 RemoteNetworkTimeout/TorAccessFailed-dominated window"
                            );
                        } else {
                            warn!(
                                new_remote_timeout = window.remote_timeout,
                                new_access_failed = window.access_failed,
                                new_net_timeout = window.net_timeout,
                                "declining channel termination: failures in this window are \
                                 RemoteNetworkTimeout/TorAccessFailed, not TorNetworkTimeout \
                                 — reconnecting over the same guards would reproduce the same \
                                 state, not fix it"
                            );
                            continue;
                        }
                    }
                }
                warn!(
                    stale_secs = since_anchor.as_secs(),
                    attempts = new_attempts,
                    alive_bridges = alive,
                    threshold_secs = stale.as_secs(),
                    consecutive_failures,
                    effective_cooldown_secs = effective_cooldown.as_secs(),
                    "no successful Tor circuit in the stale window despite attempts \
                 and alive bridges — terminating all live channels in place, \
                 possibly stale channels from a network change"
                );

                let heal_result = tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    result = readiness::guarded_heal(
                        health,
                        last_success.generation,
                        || handle.still_current(&tor) && handle.active_bridges() == active,
                        || async {
                            #[cfg(test)]
                            if health.force_unverified_heal.load(Ordering::Relaxed) {
                                return HealResult::Unverified;
                            }
                            heal(&tor).await
                        },
                    ) => result,
                };
                let Some(heal_result) = heal_result else {
                    continue;
                };
                match &heal_result {
                    HealResult::Healed => {
                        last_rebuild = Some(tokio::time::Instant::now());
                        unverified_heal_gen = None;
                        if consecutive_failures > 0 {
                            info!(
                            prior_consecutive_failures = consecutive_failures,
                            "tor stale-channel watchdog: heal succeeded — backoff counter reset"
                        );
                        }
                        consecutive_failures = 0;
                        info!(
                            "tor stale-channel watchdog: channels terminated and client \
                         reconnected successfully"
                        );
                    }
                    HealResult::StillUnhealthy => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        last_rebuild = Some(tokio::time::Instant::now());
                        unverified_heal_gen = None;
                        warn!(
                            consecutive_failures,
                            threshold = CONSECUTIVE_FAILURES_BEFORE_BACKOFF,
                            next_cooldown_secs =
                                next_cooldown(consecutive_failures, cooldown).as_secs(),
                            "tor stale-channel watchdog: channels terminated but the client \
                         did not reconnect within the verify budget — will retry after \
                         cooldown"
                        );
                    }
                    HealResult::Unverified => {
                        // Termination ran but recovery was not verified: arm the
                        // cooldown, keep the backoff counter, and count this as
                        // failed if no success arrives before the next eligible tick.
                        last_rebuild = Some(tokio::time::Instant::now());
                        unverified_heal_gen = Some(last_success.generation);
                        warn!(
                            consecutive_failures,
                            threshold = CONSECUTIVE_FAILURES_BEFORE_BACKOFF,
                            next_cooldown_secs =
                                next_cooldown(consecutive_failures, cooldown).as_secs(),
                            "tor stale-channel watchdog: channels terminated but recovery could \
                         not be verified — backoff will advance if no success arrives \
                         before the next eligible tick"
                        );
                    }
                    HealResult::TerminateFailed(e) => {
                        // Count the failure and set the cooldown either way so a
                        // persistently unreachable channel manager does not
                        // trigger a retry storm. `next_cooldown` reports what
                        // will gate the *next* attempt after this bump.
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        last_rebuild = Some(tokio::time::Instant::now());
                        warn!(
                            error = format!("{e:#}"),
                            consecutive_failures,
                            threshold = CONSECUTIVE_FAILURES_BEFORE_BACKOFF,
                            next_cooldown_secs =
                                next_cooldown(consecutive_failures, cooldown).as_secs(),
                            "tor stale-channel watchdog: could not terminate channels — \
                         will retry after cooldown"
                        );
                    }
                }
                {
                    let mut snapshot = status_tx.borrow().clone();
                    snapshot.checks_started = checks_started;
                    snapshot.consecutive_failures = consecutive_failures;
                    snapshot.last_heal = Some(HealOutcome::from(&heal_result));
                    status_tx.send_replace(snapshot);
                }
                // A heal was performed — the gate escalation restarts regardless of
                // outcome; how soon the *next* heal may run is the cooldown/backoff
                // machinery's job, not this counter's.
                gated_ticks = 0;
            }
        }),
        status: status_rx,
    })
}

/// Outcome of one heal attempt.
pub(super) enum HealResult {
    /// Channels were terminated and a caller-supplied verifier confirmed the
    /// client reconnected.
    Healed,
    /// Channels were terminated but the client did not carry traffic again
    /// according to the verifier; the caller backs off via cooldown/backoff.
    StillUnhealthy,
    /// `TorTunnel::terminate_all_channels` itself failed; no channels touched.
    TerminateFailed(anyhow::Error),
    /// Channels were terminated, but recovery was **not verified** (production
    /// runs no canary connect): no evidence the client reconnected. The
    /// watchdog arms its cooldown and counts it as failed if no success
    /// arrives before the next eligible tick.
    Unverified,
}

#[cfg(test)]
pub(crate) async fn test_heal(tor: &TorTunnel) -> bool {
    // "Performed" means the termination stage completed (Unverified).
    matches!(heal(tor).await, HealResult::Unverified)
}

/// Terminate every channel the live `tor` client tracks and report the
/// outcome. Production runs no canary connect; the watchdog judges recovery
/// from a fresh successful connect observed on the hot path.
pub(super) async fn heal(tor: &TorTunnel) -> HealResult {
    heal_with(
        || tor.terminate_all_channels().map_err(anyhow::Error::new),
        || async { None },
    )
    .await
}

pub(super) async fn heal_with<F, V, Fut>(terminate: F, verify: V) -> HealResult
where
    F: FnOnce() -> anyhow::Result<()>,
    V: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<bool>>,
{
    if let Err(error) = terminate() {
        return HealResult::TerminateFailed(error);
    }
    match verify().await {
        Some(true) => HealResult::Healed,
        Some(false) => HealResult::StillUnhealthy,
        // No canary target: the reset happened, but nobody looked at
        // whether the client recovered. Never report Healed here.
        None => HealResult::Unverified,
    }
}

#[cfg(test)]
pub(crate) async fn route_bridge_count(
    tor: &TorTunnel,
    bridges: &[BridgeLine],
    path: &Path,
) -> usize {
    let mut cursor = 0;
    match readiness::check(
        tor,
        bridges,
        path,
        &mut cursor,
        &CancellationToken::new(),
        #[cfg(test)]
        None,
    )
    .await
    {
        readiness::Outcome::Ready(n) => n,
        _ => 0,
    }
}

/// Per-tick config reload for the soft-failover loop, off the async worker
/// (H15/TS19): `Config::load_with_override` is a blocking file read.
/// Best-effort: `None` when the reload failed (the tick then skips).
pub(crate) async fn load_watchdog_config_off_worker(path: &Path) -> Option<Config> {
    let path = path.to_path_buf();
    match crate::bridge_maintenance::run_blocking_at(Site::WatchdogConfigLoad, path, |path| {
        Config::load_with_override(Some(path)).map(|loaded| loaded.into_config())
    })
    .await
    {
        Ok(cfg) => Some(cfg),
        Err(e) => {
            warn!(error = %e, "soft-failover: could not reload config");
            None
        }
    }
}

/// Number of `bridges` (of all known ones when empty) with proven reachability
/// (answered a probe, no failure since, not retired), read off the on-disk
/// health store on the blocking pool (H15/TS19). Best-effort: a missing or
/// unreadable store yields 0 and the watchdog then declines to fire.
pub(crate) async fn live_bridge_count_off_worker(
    config_path: &Path,
    bridges: &[BridgeLine],
) -> usize {
    let bridges = bridges.to_vec();
    let path = BridgeStore::resolve_path(config_path);
    crate::bridge_maintenance::run_blocking_at(Site::WatchdogStoreLoad, path, move |path| {
        match BridgeStore::load(path.to_path_buf()) {
            Ok(store) if bridges.is_empty() => Ok(store.alive_count()),
            Ok(store) => Ok(store.alive_among(&bridges)),
            Err(_) => Ok(0),
        }
    })
    .await
    .unwrap_or(0)
}

pub(super) enum BridgeLogEvent {
    StaleEvidence,
    SignalBudgetExhausted(u64),
    Degraded {
        circuit_fails: u32,
        alternative_fails: u32,
    },
    SignalFailed,
}

pub(super) fn log_bridge_event(bridge: &BridgeLine, event: BridgeLogEvent) {
    match event {
        BridgeLogEvent::StaleEvidence => debug!(
            bridge = %crate::bridge_log::summary(bridge),
            "soft-failover: circuit-failure evidence predates this process — ignoring stale evidence"
        ),
        BridgeLogEvent::SignalBudgetExhausted(signals_sent) => info!(
            bridge = %crate::bridge_log::summary(bridge),
            signals_sent,
            "soft-failover: giving up on signalling this bridge — per-bridge signal budget exhausted"
        ),
        BridgeLogEvent::Degraded {
            circuit_fails,
            alternative_fails,
        } => warn!(
            bridge = %crate::bridge_log::summary(bridge),
            circuit_fails,
            best_alternative_circuit_fails = alternative_fails,
            "bridge health degraded relative to a healthier alternative — signalling guard failure to arti"
        ),
        BridgeLogEvent::SignalFailed => warn!(
            bridge = %crate::bridge_log::summary(bridge),
            error_class = "signal_guard_failure",
            "soft-failover: failed to signal guard failure"
        ),
    }
}

/// Wall-clock timestamp for public status only.
pub(super) fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
