//! Observation recording for [`BridgeStore`]: probe outcomes, circuit- and
//! channel-layer successes and failures, source attribution, and pruning of
//! dead entries.

use super::*;

impl Entry {
    /// Never probed, never channel-proven, never verified, no circuit
    /// failures and not retired: an entry existing only because a source
    /// listed the bridge. A circuit failure is an observation, so such a
    /// record is not subject to the unprobed limit.
    pub(super) fn is_unprobed(&self) -> bool {
        !self.is_retired()
            && self.fails == 0
            && self.circuit_fails == 0
            && self.ok_count == 0
            && self.channel_ok_count == 0
            && self.verified_count == 0
            && self.last_ok.is_none()
    }
}

impl BridgeStore {
    /// Record a successful probe: reset the failure counter and stamp the
    /// success time + latency. (Test helper; production goes through
    /// [`Self::note_probe_round`].)
    #[cfg(test)]
    pub(super) fn record(&mut self, bridge: BridgeLine, latency: Duration) {
        self.record_at(bridge, latency, OffsetDateTime::now_utc());
    }

    pub(super) fn record_at(&mut self, bridge: BridgeLine, latency: Duration, now: OffsetDateTime) {
        let key = key_of(&bridge);
        let e = self.entries.entry(key).or_insert_with(|| Entry {
            bridge: bridge.clone(),
            last_ok: None,
            last_attempt: now,
            last_latency: latency,
            fails: 0,
            ok_count: 0,
            channel_ok_count: 0,
            last_channel_ok: None,
            verified_count: 0,
            last_verified: None,
            last_verification_attempt: None,
            circuit_fails: 0,
            last_circuit_observation: now,
            sources: Default::default(),
        });
        e.bridge = bridge;
        e.last_ok = Some(now);
        e.last_attempt = now;
        e.last_latency = latency;
        e.fails = 0;
        e.ok_count = e.ok_count.saturating_add(1);
    }

    /// Apply the outcome of a probe round and prune dead bridges.
    ///
    /// `probed` is every bridge that was attempted; `alive` is the subset
    /// that responded (with latency). A reachable bridge resets its TCP
    /// failures; an unreachable one bumps its `fails` counter at most once
    /// per `fail_window`. Any bridge whose `fails` reaches `max_fails`
    /// **or** whose `circuit_fails` reaches `max_circuit_fails` is returned
    /// for config removal. Ordinary health is evicted, preserving only prior
    /// confirmation history. Permanent verdicts remain and may be reported again.
    /// A round with no responders may indicate a local outage
    /// and is ignored entirely. Each threshold independently disables its
    /// pruning rule at zero or `u32::MAX`, even for retired entries.
    ///
    /// Pure w.r.t. `now` so it is unit-testable.
    pub fn note_probe_round(
        &mut self,
        probed: &[BridgeLine],
        alive: &[(BridgeLine, Duration)],
        now: OffsetDateTime,
        fail_window: Duration,
        max_fails: u32,
        max_circuit_fails: u32,
    ) -> Vec<BridgeLine> {
        use std::collections::HashSet;
        if alive.is_empty() {
            return Vec::new();
        }

        let alive_keys: HashSet<Key> = alive.iter().map(|(b, _)| key_of(b)).collect();

        for (bridge, latency) in alive {
            self.record_at(bridge.clone(), *latency, now);
        }
        for bridge in probed {
            if alive_keys.contains(&key_of(bridge)) {
                continue;
            }
            self.note_failure_at(bridge, now, fail_window);
        }

        self.prune(max_fails, max_circuit_fails)
    }

    /// Count bridges that failed after the round that probed them was recorded
    /// with responders, without recording those responders a second time.
    /// Rate limit and pruning as in [`Self::note_probe_round`].
    pub fn note_late_failures(
        &mut self,
        failed: &[BridgeLine],
        now: OffsetDateTime,
        fail_window: Duration,
        max_fails: u32,
        max_circuit_fails: u32,
    ) -> Vec<BridgeLine> {
        for bridge in failed {
            self.note_failure_at(bridge, now, fail_window);
        }
        self.prune(max_fails, max_circuit_fails)
    }

    /// Record a circuit-layer failure observed from arti's tracing events.
    /// Rate-limited: at most one bump per `window`. Returns true if the
    /// counter was incremented this call. If the bridge is unknown to the
    /// store, it is inserted with `circuit_fails = 1`.
    ///
    /// Pure w.r.t. `now` for unit testing.
    pub fn note_circuit_failure_at(
        &mut self,
        bridge: &BridgeLine,
        now: OffsetDateTime,
        window: Duration,
    ) -> bool {
        let key = key_of(bridge);
        match self.entries.get_mut(&key) {
            Some(e) => {
                if observation_elapsed(e.last_circuit_observation, now, window)
                    && e.circuit_fails < RETIRED_CIRCUIT_FAILS - 1
                {
                    e.circuit_fails += 1;
                    e.last_circuit_observation = now;
                    true
                } else {
                    false
                }
            }
            None => {
                self.entries.insert(
                    key,
                    Entry {
                        bridge: bridge.clone(),
                        last_ok: None,
                        last_attempt: now,
                        last_latency: Duration::ZERO,
                        fails: 0,
                        ok_count: 0,
                        channel_ok_count: 0,
                        last_channel_ok: None,
                        verified_count: 0,
                        last_verified: None,
                        last_verification_attempt: None,
                        circuit_fails: 1,
                        last_circuit_observation: now,
                        sources: Default::default(),
                    },
                );
                true
            }
        }
    }

    /// Mark a bridge as permanently unusable, regardless of the caller's
    /// failure window or threshold.
    ///
    /// Most channel failures are transient and deserve the rate-limited
    /// counting `note_circuit_failure_at` does. Some are verdicts: a relay whose
    /// identity does not match the fingerprint in the bridge line will never
    /// match it, because the line is stale rather than the relay unreachable.
    /// Counting those slowly means re-selecting a known-dead bridge for hours,
    /// and they are especially costly for webtunnel, where the endpoint stays
    /// perfectly reachable and so keeps ranking well.
    pub fn note_permanent_failure_at(&mut self, bridge: &BridgeLine, now: OffsetDateTime) {
        let key = key_of(bridge);
        let entry = self.entries.entry(key).or_insert_with(|| Entry {
            bridge: bridge.clone(),
            last_ok: None,
            last_attempt: now,
            last_latency: Duration::ZERO,
            fails: 0,
            ok_count: 0,
            channel_ok_count: 0,
            last_channel_ok: None,
            verified_count: 0,
            last_verified: None,
            last_verification_attempt: None,
            circuit_fails: 0,
            last_circuit_observation: now,
            sources: Default::default(),
        });
        entry.circuit_fails = RETIRED_CIRCUIT_FAILS;
        entry.last_circuit_observation = now;
    }

    /// Credit `source` with having offered `bridge`.
    ///
    /// Additive rather than overwriting: the same line is routinely published
    /// by several collectors, and crediting only the first would make every
    /// other one look barren for bridges it genuinely supplies. Creates a
    /// bare entry if the bridge has not been probed yet, so a source can be
    /// judged even before its bridges have been tried.
    pub fn note_source_at(&mut self, bridge: &BridgeLine, source: &str, now: OffsetDateTime) {
        let entry = self.entries.entry(key_of(bridge)).or_insert_with(|| Entry {
            bridge: bridge.clone(),
            last_ok: None,
            last_attempt: now,
            last_latency: Duration::ZERO,
            fails: 0,
            ok_count: 0,
            channel_ok_count: 0,
            last_channel_ok: None,
            verified_count: 0,
            last_verified: None,
            last_verification_attempt: None,
            circuit_fails: 0,
            last_circuit_observation: now,
            sources: Default::default(),
        });
        let label = source.to_owned();
        if entry.sources.insert(label.clone()) {
            *self.source_offered.entry(label).or_insert(0) += 1;
        }
    }

    /// Whether this bridge has been retired, i.e. proven unusable as configured
    /// rather than just unreliable. Callers selecting candidates should skip
    /// these: they stay reachable, so reachability-based checks keep voting for
    /// them.
    pub fn is_retired(&self, bridge: &BridgeLine) -> bool {
        self.entries
            .get(&key_of(bridge))
            .is_some_and(Entry::is_retired)
    }

    /// Whether `bridge`'s most recent probe attempt was today (UTC, by `today`'s date) and it
    /// failed (`fails > 0` -- a success would have reset it to zero). Lets a caller skip
    /// re-checking a bridge already known dead as of earlier today without waiting through its
    /// live timeout again; unknown to the store at all reads as "not known dead", not "dead".
    /// An attempt stamped beyond the clock tolerance in the future has no known time and does
    /// not count.
    pub fn failed_today(&self, bridge: &BridgeLine, today: OffsetDateTime) -> bool {
        self.entries.get(&key_of(bridge)).is_some_and(|e| {
            e.fails > 0
                && e.last_attempt.date() == today.date()
                && e.last_attempt - today <= crate::TIMESTAMP_FUTURE_TOLERANCE
        })
    }

    /// Record a circuit-layer success observed from arti's tracing events:
    /// resets `circuit_fails` to 0 and stamps `last_circuit_observation`.
    /// No-op for an unknown or retired bridge — circuit successes only matter for
    /// bridges we are tracking via TCP probes too.
    pub fn note_circuit_success_at(&mut self, bridge: &BridgeLine, now: OffsetDateTime) {
        if let Some(e) = self.entries.get_mut(&key_of(bridge)) {
            if e.is_retired() {
                return;
            }
            e.circuit_fails = 0;
            e.last_circuit_observation = now;
        }
    }

    /// Record a successful pluggable-transport channel warm-up. This is
    /// deliberately separate from TCP probe and end-to-end circuit counters:
    /// a warm channel is a strong rotation signal, but it is not proof that a
    /// multi-hop circuit can carry arbitrary traffic.
    pub fn note_channel_success_at(&mut self, bridge: &BridgeLine, now: OffsetDateTime) {
        if let Some(e) = self.entries.get_mut(&key_of(bridge)) {
            e.channel_ok_count = e.channel_ok_count.saturating_add(1);
            e.last_channel_ok = Some(now);
        }
    }

    /// Record that a full circuit through this bridge actually reached the
    /// open internet (`verify_bridge_reachable`, not merely a channel open).
    /// No-op if the bridge is not already tracked -- verification only ever
    /// runs against bridges the store already knows about (channel-proven
    /// candidates), never as a way to introduce a new entry.
    pub fn note_circuit_verified_at(&mut self, bridge: &BridgeLine, now: OffsetDateTime) {
        if let Some(e) = self.entries.get_mut(&key_of(bridge)) {
            e.verified_count = e.verified_count.saturating_add(1);
            e.last_verified = Some(now);
            e.last_verification_attempt = Some(now);
        }
    }

    /// Advance verification scheduling even when the check failed.
    pub fn note_verification_attempt_at(&mut self, bridge: &BridgeLine, now: OffsetDateTime) {
        if let Some(entry) = self.entries.get_mut(&key_of(bridge)) {
            entry.last_verification_attempt = Some(now);
        }
    }

    /// Bump the failure counter for one bridge, respecting the rate limit.
    /// Returns true if the counter was incremented this call.
    pub(super) fn note_failure_at(
        &mut self,
        bridge: &BridgeLine,
        now: OffsetDateTime,
        window: Duration,
    ) -> bool {
        let key = key_of(bridge);
        match self.entries.get_mut(&key) {
            Some(e) => {
                // Rate-limit: only one increment per `window`.
                if observation_elapsed(e.last_attempt, now, window) {
                    e.fails = e.fails.saturating_add(1);
                    e.last_attempt = now;
                    true
                } else {
                    false
                }
            }
            None => {
                // First time we see this bridge and it already failed.
                self.entries.insert(
                    key,
                    Entry {
                        bridge: bridge.clone(),
                        last_ok: None,
                        last_attempt: now,
                        last_latency: Duration::ZERO,
                        fails: 1,
                        ok_count: 0,
                        channel_ok_count: 0,
                        last_channel_ok: None,
                        verified_count: 0,
                        last_verified: None,
                        last_verification_attempt: None,
                        circuit_fails: 0,
                        last_circuit_observation: now,
                        sources: Default::default(),
                    },
                );
                true
            }
        }
    }

    /// Whether this exact identity was ever channel-confirmed or verified.
    /// Protects against twin cleanup, not evidence of current health.
    #[must_use]
    pub fn has_confirmation_history(&self, bridge: &BridgeLine) -> bool {
        let key = key_of(bridge);
        self.confirmation_history.contains_key(&key)
            || self
                .entries
                .get(&key)
                .is_some_and(|e| e.channel_ok_count > 0 || e.verified_count > 0)
    }

    /// Report threshold crossings without forgetting permanent verdicts.
    fn prune(&mut self, max_fails: u32, max_circuit_fails: u32) -> Vec<BridgeLine> {
        let prune_tcp = !matches!(max_fails, 0 | u32::MAX);
        let prune_circuits = !matches!(max_circuit_fails, 0 | u32::MAX);
        if !prune_tcp && !prune_circuits {
            return Vec::new();
        }
        let mut dead = Vec::new();
        let history = &mut self.confirmation_history;
        self.entries.retain(|key, e| {
            if (prune_tcp && e.fails >= max_fails)
                || (prune_circuits && e.circuit_fails >= max_circuit_fails)
            {
                dead.push(e.bridge.clone());
                // Config pruning can be suppressed, and seeds can reintroduce
                // the same identity even after a successful config edit.
                if e.is_retired() {
                    return true;
                }
                if e.channel_ok_count > 0 || e.verified_count > 0 {
                    history.insert(key.clone(), e.bridge.clone());
                }
                return false;
            }
            true
        });
        dead
    }

    /// Keys of unprobed entries that exceed the age or count limits: first
    /// those older than [`UNPROBED_MAX_AGE`], then the oldest by
    /// `last_attempt` until within [`MAX_UNPROBED_ENTRIES`].
    pub(super) fn unprobed_eviction_keys(
        &self,
        now: OffsetDateTime,
    ) -> std::collections::BTreeSet<Key> {
        let cutoff = now - UNPROBED_MAX_AGE;
        let mut evicted = std::collections::BTreeSet::new();
        let mut kept: Vec<(OffsetDateTime, Key)> = Vec::new();
        for (key, entry) in &self.entries {
            if !entry.is_unprobed() {
                continue;
            }
            let attempt = clamp_future(entry.last_attempt, now);
            if attempt < cutoff {
                evicted.insert(key.clone());
            } else {
                kept.push((attempt, key.clone()));
            }
        }
        if kept.len() > MAX_UNPROBED_ENTRIES {
            kept.sort_by(|(a_ts, a_key), (b_ts, b_key)| {
                a_ts.cmp(b_ts).then_with(|| a_key.cmp(b_key))
            });
            let excess = kept.len() - MAX_UNPROBED_ENTRIES;
            for (_, key) in kept.into_iter().take(excess) {
                evicted.insert(key);
            }
        }
        evicted
    }

    /// Drop stale and excess unprobed entries, leaving probed, confirmed and
    /// retired records untouched. Never touches confirmation history.
    /// Returns the number of entries removed.
    pub(crate) fn enforce_unprobed_limits(&mut self, now: OffsetDateTime) -> usize {
        let keys = self.unprobed_eviction_keys(now);
        let removed = keys.len();
        for key in &keys {
            self.entries.remove(key);
        }
        removed
    }
}
