//! Bridge rotation helpers shared by the watchdog top-up, reset, circuit-verify
//! and re-probe paths.

use std::collections::HashMap;

use super::*;

/// Read the circuit-verification queue on Tokio's blocking pool and join the job.
///
/// Only currently configured bridges are verified: the filter runs before the
/// bounded selection, so stale store entries cannot crowd the batch.
pub(super) async fn needing_circuit_verification_async(
    bridge_health: &BridgeHealthContext,
    configured: &[BridgeLine],
) -> Vec<BridgeLine> {
    let path = bridge_store_path(bridge_health.config_path.as_deref());
    let active: HashSet<String> = configured.iter().map(|b| b.to_string()).collect();
    let job = tokio::task::spawn_blocking(move || {
        BridgeStore::load(path).map(|store| {
            store.needing_circuit_verification(
                OffsetDateTime::now_utc(),
                CIRCUIT_VERIFY_MAX_AGE,
                CIRCUIT_VERIFY_BATCH,
                |bridge| active.contains(&bridge.to_string()),
            )
        })
    });
    match job.await {
        Ok(Ok(due)) => due,
        Ok(Err(error)) => {
            warn!(error = %error, "circuit-verify: failed to load bridge store");
            Vec::new()
        }
        Err(error) => {
            warn!(error = %error, "circuit-verify: bridge-store load task failed");
            Vec::new()
        }
    }
}

/// Parse excluded strings into canonical identities; unparseable entries are
/// skipped rather than matching nothing by accident.
fn excluded_identities(exclude: &HashSet<String>) -> HashSet<bridge_probe::BridgeIdentity> {
    exclude
        .iter()
        .filter_map(|text| text.parse::<BridgeLine>().ok())
        .map(|bridge| bridge_probe::bridge_identity(&bridge))
        .collect()
}

/// Choose the next warm-up batch: proven-alive candidates ranked first, then
/// unranked (never-probed) configured candidates fill the remaining slots, so
/// the top-up never starves once the proven pool is exhausted.
///
/// Exclusion and dedup use the canonical [`bridge_probe::bridge_identity`], and
/// ranked results are mapped back to the configured lines, so a stored line that
/// differs from the configuration only in non-identity params cannot bypass an
/// exclusion or overwrite the configured text.
pub(super) fn select_topup_batch(
    configured: &[BridgeLine],
    bridge_health: &BridgeHealthContext,
    exclude: &HashSet<String>,
    batch_size: usize,
) -> Vec<BridgeLine> {
    let excluded_ids = excluded_identities(exclude);
    let store_path = bridge_store_path(bridge_health.config_path.as_deref());
    let store = BridgeStore::load(store_path).ok();
    let mut seen: HashSet<bridge_probe::BridgeIdentity> = HashSet::new();
    let mut configured_by_id: HashMap<bridge_probe::BridgeIdentity, BridgeLine> = HashMap::new();
    let mut candidates: Vec<BridgeLine> = Vec::new();
    for bridge in configured {
        let id = bridge_probe::bridge_identity(bridge);
        if excluded_ids.contains(&id)
            || store.as_ref().is_some_and(|store| store.is_retired(bridge))
            || !seen.insert(id.clone())
        {
            continue;
        }
        configured_by_id.insert(id, bridge.clone());
        candidates.push(bridge.clone());
    }
    let Some(store) = &store else {
        return candidates.into_iter().take(batch_size).collect();
    };
    let mut batch: Vec<BridgeLine> = store
        .healthiest_among(&candidates, batch_size)
        .into_iter()
        .map(|stored| {
            configured_by_id
                .get(&bridge_probe::bridge_identity(&stored))
                .cloned()
                .unwrap_or(stored)
        })
        .collect();
    if batch.len() < batch_size {
        let ranked: HashSet<bridge_probe::BridgeIdentity> =
            batch.iter().map(bridge_probe::bridge_identity).collect();
        for bridge in candidates {
            if batch.len() >= batch_size {
                break;
            }
            if !ranked.contains(&bridge_probe::bridge_identity(&bridge)) {
                batch.push(bridge);
            }
        }
    }
    batch
}

/// Run [`select_topup_batch`] without doing bridge-store I/O on a Tokio worker.
pub(super) async fn select_topup_batch_async(
    configured: &[BridgeLine],
    bridge_health: &BridgeHealthContext,
    exclude: &HashSet<String>,
    batch_size: usize,
) -> Vec<BridgeLine> {
    let excluded_ids = excluded_identities(exclude);
    let mut seen: HashSet<bridge_probe::BridgeIdentity> = HashSet::new();
    let fallback: Vec<BridgeLine> = configured
        .iter()
        .filter(|bridge| {
            let id = bridge_probe::bridge_identity(bridge);
            !excluded_ids.contains(&id) && seen.insert(id)
        })
        .take(batch_size)
        .cloned()
        .collect();
    let configured = configured.to_vec();
    let exclude = exclude.clone();
    let bridge_health = bridge_health.clone();
    match tokio::task::spawn_blocking(move || {
        select_topup_batch(&configured, &bridge_health, &exclude, batch_size)
    })
    .await
    {
        Ok(selected) => selected,
        Err(error) => {
            warn!(error = %error, "bridge-store top-up selection task failed; using configured pool");
            fallback
        }
    }
}

/// Replace the rotation pool after a reset warm-up: drop retired bridges, then
/// swap in whatever warmed unconditionally (possibly nothing) and return the
/// list to publish as active bridges.
pub(super) fn reset_rotation_pool(
    rotation: &mut Vec<(BridgeLine, Duration)>,
    pool: &WarmPool,
) -> Vec<BridgeLine> {
    if !pool.retired.is_empty() {
        let retired: HashSet<String> = pool.retired.iter().map(|b| b.to_string()).collect();
        rotation.retain(|(b, _)| !retired.contains(&b.to_string()));
    }
    *rotation = pool.warmed.clone();
    rotation.iter().map(|(bridge, _)| bridge.clone()).collect()
}

/// Guard preventing overlapping re-probe sweeps; clears the flag on drop.
pub(super) struct ReprobeSweep(Arc<AtomicBool>);

impl ReprobeSweep {
    /// Claim the sweep flag; `None` if a sweep is already running.
    pub(super) fn try_begin(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        Some(Self(Arc::clone(flag)))
    }
}

impl Drop for ReprobeSweep {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Serialises channel resets with warm-pool publications. The epoch check and
/// the publication happen under one lock, so a warm-up started before a reset
/// can never write after it.
pub(super) struct PublishGate(Mutex<u64>);

impl PublishGate {
    pub(super) const fn new() -> Self {
        Self(Mutex::new(0))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, u64> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Capture before warming; pass to [`Self::publish_if_current`].
    pub(super) fn epoch(&self) -> u64 {
        *self.lock()
    }

    /// Void every warm-up in flight. Call before the channels are closed.
    pub(super) fn invalidate(&self) {
        *self.lock() += 1;
    }

    /// Run `publish` unless a reset happened since `captured` was taken.
    pub(super) fn publish_if_current(&self, captured: u64, publish: impl FnOnce()) -> bool {
        let epoch = self.lock();
        let current = *epoch == captured;
        if current {
            publish();
        }
        current
    }

    #[cfg(test)]
    pub(super) fn is_held(&self) -> bool {
        self.0.try_lock().is_err()
    }
}

/// The gate of the engine's active-bridge list.
pub(super) static WARM_GATE: PublishGate = PublishGate::new();
