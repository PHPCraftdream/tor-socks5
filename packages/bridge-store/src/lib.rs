//! Persistent health store for bridges, kept next to the active config.
//!
//! Tracks every bridge we have probed, with its reachability history:
//! last successful probe, last failure-counter bump, and a `fails`
//! counter. The store drives bridge lifecycle:
//!
//! * a successful probe resets `fails` to 0 and stamps `ok`;
//! * a failed probe bumps `fails` — but at most once per `fail_window`
//!   (so a burst of retries counts once), stamping `attempt`;
//! * once `fails` reaches `max_fails`, the bridge is pruned (returned to
//!   the caller so it can also be dropped from the config).
//!
//! Failures are observed at the **probe** layer (TCP / obfs4 / webtunnel
//! reachability), which is what this process controls directly — arti
//! owns the live bridge connections and does not surface per-bridge
//! runtime failures to us.
//!
//! File format (line-based, plain text), one metadata comment per bridge:
//!
//! ```text
//! # fails=0 attempt=2026-05-14T15:00:12Z ok=2026-05-14T15:00:12Z latency=234ms
//! obfs4 1.2.3.4:80 ABCDEF... cert=... iat-mode=0
//! ```
//!
//! Dedup key: [`bridge_probe::BridgeIdentity`] includes transport, address,
//! fingerprint, carrier identity, and the obfs4 certificate.
//!
//! Shared by the CLI angel (`apps/socks5-proxy`) and the Android JNI
//! engine (`packages/android-ffi`) — both processes probe bridges and want
//! to remember which ones tend to work across restarts.
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bridge_line::BridgeLine;
use time::{OffsetDateTime, SignedDuration};

mod downloaded;
pub use downloaded::DownloadedBridges;
mod observe;
mod persistence;
mod stats;

type Identity = bridge_probe::BridgeIdentity;
type Key = Arc<Identity>;

#[derive(Debug, Clone)]
struct Entry {
    bridge: BridgeLine,
    /// Last time a probe succeeded, if ever.
    last_ok: Option<OffsetDateTime>,
    /// Last time the failure counter was touched (bumped or reset). Used
    /// to rate-limit `fails` increments to once per `fail_window`.
    last_attempt: OffsetDateTime,
    /// Latency of the last successful probe.
    last_latency: Duration,
    /// Consecutive TCP-probe failure count (reset to 0 on any TCP success).
    fails: u32,
    /// Cumulative count of successful probes over the bridge's lifetime.
    /// Never reset — a long-lived, frequently-reachable bridge accrues a
    /// high count, so this is our persistent **stability** signal (used to
    /// order bridges for arti: more-proven first, then by latency).
    ok_count: u32,
    /// Number of successful PT/channel warm-ups. Unlike `ok_count`, this is
    /// recorded only after the transport channel itself accepted a connection.
    channel_ok_count: u32,
    /// Most recent successful PT/channel warm-up.
    last_channel_ok: Option<OffsetDateTime>,
    /// Number of times a full circuit through this bridge actually reached
    /// the open internet (`arti_wrapper::TorTunnel::verify_bridge_reachable`),
    /// not merely opened a channel. This is the standard the QR-scan
    /// verification flow already holds every scanned bridge to; the
    /// background watchdog applies the same check to a slow trickle of the
    /// already channel-proven pool (see `engine.rs`'s circuit-verify tick),
    /// since running it against the whole pool on every reprobe would be
    /// prohibitively expensive (see `docs/design/real-connectivity-bridge-
    /// verification.md`).
    verified_count: u32,
    /// Most recent successful end-to-end circuit verification.
    last_verified: Option<OffsetDateTime>,
    last_verification_attempt: Option<OffsetDateTime>,
    /// Consecutive **circuit-layer** failure count, observed from arti's
    /// own tracing events (per-guard usability reports). Distinct from
    /// `fails` (TCP-probe layer): a bridge whose TCP/TLS works but whose
    /// descriptor or fingerprint is stale answers reachability probes yet
    /// can't carry multi-hop circuits. Resets to 0 on a circuit success.
    circuit_fails: u32,
    /// Last time the circuit-failure counter was touched (bumped or reset).
    /// Used to rate-limit `circuit_fails` to once per
    /// `circuit_observation_window` (arti retries quickly; we mustn't
    /// count each retry as a fresh failure).
    last_circuit_observation: OffsetDateTime,
    /// Labels of the sources that offered this bridge. A line published by
    /// several collectors credits all of them, or a good source looks barren
    /// merely because another published the same line first.
    sources: std::collections::BTreeSet<String>,
}

/// `circuit_fails` value marking a bridge as permanently unusable, rather than
/// merely failing often. Written by
/// [`BridgeStore::note_permanent_failure_at`].
const RETIRED_CIRCUIT_FAILS: u32 = u32::MAX;

/// How far into the future a stored timestamp may sit and still be believed.
///
/// Covers real clock skew (NTP convergence after a cold boot, a sender a
/// minute or two ahead). Anything further is a mis-set clock, and left
/// unclamped it would freeze failure counters and verification schedules.
pub(crate) const TIMESTAMP_FUTURE_TOLERANCE: Duration = Duration::from_secs(5 * 60);

/// Clamp a timestamp further ahead than [`TIMESTAMP_FUTURE_TOLERANCE`] to
/// `now`; anything within tolerance (or in the past) is returned unchanged.
/// Used only for unprobed-entry age/ordering, never for window checks.
pub(crate) fn clamp_future(ts: OffsetDateTime, now: OffsetDateTime) -> OffsetDateTime {
    if ts - now > TIMESTAMP_FUTURE_TOLERANCE {
        now
    } else {
        ts
    }
}

/// Whether `window` has elapsed between `stamp` and `now`.
///
/// A stamp more than [`TIMESTAMP_FUTURE_TOLERANCE`] in the future means the
/// observation time is unknown (a mis-set writer clock), so every window
/// counts as elapsed: failure counters and verification schedules must not
/// freeze until that date.
pub(crate) fn observation_elapsed(
    stamp: OffsetDateTime,
    now: OffsetDateTime,
    window: Duration,
) -> bool {
    let delta = now - stamp;
    let future_tolerance = SignedDuration::seconds(TIMESTAMP_FUTURE_TOLERANCE.as_secs() as i64);
    delta >= window || delta < -future_tolerance
}

/// Cap on records that have never been probed. Bridges written off
/// permanently are kept without limit.
pub const MAX_UNPROBED_ENTRIES: usize = 10_000;

/// Age after which an unprobed, never-confirmed record is dropped.
pub(crate) const UNPROBED_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// One transport's slice of the health store, for a status display.
///
/// The three counts answer progressively stronger questions, and the gaps
/// between them are the interesting part: `known` is what has been seen,
/// `alive` what answered a reachability probe, `channel_proven` what actually
/// completed a Tor channel. A transport with many alive and no channel-proven
/// bridges looks healthy and is not — the case that cost this project a day.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransportStats {
    /// `obfs4`, `webtunnel`, or `plain` for bridges with no transport.
    pub transport: String,
    /// Bridges of this transport the store has seen: every entry,
    /// retired ones included. Compare against the caller's configured
    /// pool to spot bridges that have never been probed.
    pub known: usize,
    /// Of those, bridges with proven reachability: at least one
    /// successful probe ever (`ok_count > 0`) and none since
    /// (`fails == 0`). Retired bridges are excluded — see
    /// [`retired`](Self::retired).
    pub alive: usize,
    /// Of those, bridges that have completed a Tor channel at least
    /// once. The gap to [`alive`](Self::alive) is bridges that answer
    /// reachability probes but cannot carry traffic.
    pub channel_proven: usize,
    /// Bridges marked permanently unusable
    /// ([`BridgeStore::note_permanent_failure_at`]). Counted here and in
    /// [`known`](Self::known), but excluded from the usable counts and
    /// timestamps below.
    pub retired: usize,
    /// Freshest successful reachability probe among this transport's
    /// non-retired bridges; `None` if none has ever probed OK.
    pub last_probe_ok: Option<OffsetDateTime>,
    /// Freshest successful PT/channel warm-up among the same bridges;
    /// `None` if none has ever carried a channel.
    pub last_channel_ok: Option<OffsetDateTime>,
}

/// What one bridge-list source has yielded, for scoring and for display.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceStats {
    /// The bridge-list source this row aggregates — the same label the
    /// store records on each entry that source offered
    /// ([`BridgeStore::sources_of`]).
    pub label: String,
    /// Bridges this source has offered, whether or not they ever worked.
    pub offered: usize,
    /// Of those, how many answered a reachability probe.
    pub alive: usize,
    /// Of those, how many actually carried a Tor channel.
    pub channel_proven: usize,
    /// Of those, how many were retired as permanently unusable.
    pub retired: usize,
}

impl SourceStats {
    /// Whether this source has supplied enough bridges to be judged, and none
    /// of them ever worked.
    ///
    /// The sample floor matters: a source that has offered two bridges and had
    /// no luck yet is unremarkable, while one that has offered hundreds without
    /// a single reachable bridge has stopped being a source of bridges. Judged
    /// on reachability rather than on completed channels, because
    /// channel-proven counts stay at zero for any bridge the client has simply
    /// never selected.
    pub fn is_barren(&self, min_sample: usize) -> bool {
        self.offered >= min_sample && self.alive == 0
    }
}

/// One-lookup snapshot of a bridge's health counters, read through
/// [`BridgeStore::health_snapshot`]. Each field is identical to the
/// corresponding individual getter; only the number of key rebuilds and map
/// lookups differs (one here, one per getter otherwise).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthSnapshot {
    /// Consecutive TCP-probe failures per the last probe round
    /// ([`BridgeStore::tcp_fails`]).
    pub tcp_fails: u32,
    /// Consecutive circuit-layer failure count ([`BridgeStore::circuit_fails`]).
    pub circuit_fails: u32,
    /// Successful end-to-end circuit verifications
    /// ([`BridgeStore::verified_count`]).
    pub verified_count: u32,
    /// Cumulative successful-probe count ([`BridgeStore::ok_count`]).
    pub ok_count: u32,
    /// When the circuit-failure counter was last touched
    /// ([`BridgeStore::last_circuit_observation`]).
    pub last_circuit_observation: Option<OffsetDateTime>,
}

impl Entry {
    fn is_retired(&self) -> bool {
        self.circuit_fails == RETIRED_CIRCUIT_FAILS
    }

    /// Proven alive: at least one successful probe ever (`ok_count > 0`),
    /// no failure since (`fails == 0`), and not retired. The same filter
    /// [`BridgeStore::healthiest_bridges`] applies: absence of failure alone
    /// proves nothing — a source-attributed entry starts with `fails == 0`
    /// and `ok_count == 0`, and a retired bridge keeps a spotless TCP record.
    fn is_proven_alive(&self) -> bool {
        self.fails == 0 && self.ok_count > 0 && !self.is_retired()
    }

    fn key(&self) -> Key {
        // Rebuilds the identity from `self.bridge` by reparsing the line: an
        // entry does not keep its own copy of the map key, and the map cannot
        // be reached from here. The load path is the only caller, so this
        // costs one parse per stored line when reading the store file.
        key_of(&self.bridge)
    }
}

// Number of identity constructions `key_of` performed on this thread.
// Test-only seam (TS17-06): ranking code must build each bridge's key once
// per pass, not once per comparison. Thread-local so concurrently running
// tests cannot pollute each other's counts.
#[cfg(test)]
thread_local! {
    pub(crate) static TEST_IDENTITY_BUILDS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

// Resets TEST_IDENTITY_BUILDS to zero.
#[cfg(test)]
pub(crate) fn test_identity_builds_reset() {
    TEST_IDENTITY_BUILDS.with(|count| count.set(0));
}

// Reads TEST_IDENTITY_BUILDS.
#[cfg(test)]
pub(crate) fn test_identity_builds() -> usize {
    TEST_IDENTITY_BUILDS.with(std::cell::Cell::get)
}

fn key_of(b: &BridgeLine) -> Key {
    #[cfg(test)]
    TEST_IDENTITY_BUILDS.with(|count| count.set(count.get() + 1));
    Arc::new(bridge_probe::bridge_identity(b))
}

/// In-memory health store for the bridge pool, loaded from — and saved
/// back to — the `.alive-bridges.log` file at [`path`](Self::path): one
/// bridge line per entry, its counters kept in the `#` meta comment
/// lines interleaved with it. Entries are keyed by bridge identity, so
/// a re-published line updates the existing entry instead of adding a
/// duplicate.
#[derive(Debug, Clone)]
pub struct BridgeStore {
    path: PathBuf,
    entries: BTreeMap<Key, Entry>,
    // Evicted confirmations are not health entries, even after re-probing.
    confirmation_history: BTreeMap<Key, BridgeLine>,
    // Lifetime offers per source, kept apart from the entry cap so evicting
    // unprobed entries does not erase "source X offered N bridges".
    source_offered: BTreeMap<String, u64>,
}

impl BridgeStore {
    /// The file this store was loaded from and is written back to by
    /// [`save`](Self::save) — the path resolved by
    /// [`BridgeStore::resolve_path`] (next to the main config, same
    /// stem, `.alive-bridges.log` suffix).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Number of entries in the store, retired ones included.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the store holds no entries — e.g. it was loaded from a
    /// missing file, which yields an empty store rather than an error.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests;
