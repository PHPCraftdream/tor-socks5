use super::probe::dns_invalidation::{cache_identity, next_cache_version};
use super::*;

#[cfg(test)]
pub(crate) use crate::dns_persist::{
    capture_persist_snapshots_with_generation, dns_load_thread_recorded,
};
#[allow(unused_imports)]
pub(super) use crate::dns_persist::{
    deferred_future_dns_store, disk_fallback_answer, disk_fallback_store, format_persisted_line,
    merge_disk_fallback_entry, now_unix, parse_persisted_line, parse_persisted_line_raw,
    persist_path_generation_slot, save_persisted_dns_cache_with_writer,
    stamp_beyond_future_tolerance, PersistPathState, PersistSnapshot, PersistedAnswer,
    DNS_TIMESTAMP_FUTURE_TOLERANCE,
};
pub use crate::dns_persist::{
    load_persisted_dns_cache, load_persisted_dns_cache_async, save_persisted_dns_cache,
};

#[cfg(test)]
pub(super) use super::probe::dns_invalidation::{
    cached_doh_answer, forget_dns_answer, stale_fallback_answer,
};
pub(super) use super::probe::dns_invalidation::{
    cached_doh_answer_observed, stale_fallback_answer_observed,
};

/// Controls how hostname-based bridge targets are resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverPolicy {
    /// Use the built-in pool of encrypted DNS-over-HTTPS providers.
    pub doh_enabled: bool,
    /// Permit the operating-system resolver if DoH is disabled or unavailable.
    pub system_fallback: bool,
}

impl Default for ResolverPolicy {
    fn default() -> Self {
        Self {
            doh_enabled: true,
            system_fallback: false,
        }
    }
}

/// Public DoH services are queried in parallel. The first successful answer
/// wins, which naturally prefers the currently reachable/fastest provider;
/// this also avoids pinning Android users to a single blocked DNS service.
pub(super) const DOH_PROVIDERS: &[(&str, &str, &str)] = &[
    // Cloudflare (two anycast addresses, unfiltered).
    ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
    ("1.0.0.1", "cloudflare-dns.com", "/dns-query"),
    // Google Public DNS -- one of the most heavily anycast-routed, hardest-to-block
    // IP pairs in existence; blocking it costs the censor collateral damage far
    // beyond DNS circumvention. Notably absent before: adding it is one line.
    ("8.8.8.8", "dns.google", "/dns-query"),
    ("8.8.4.4", "dns.google", "/dns-query"),
    // Quad9 secure and no-threat-blocking variants.
    ("9.9.9.9", "dns.quad9.net", "/dns-query"),
    ("149.112.112.112", "dns.quad9.net", "/dns-query"),
    ("9.9.9.10", "dns10.quad9.net", "/dns-query"),
    ("149.112.112.10", "dns10.quad9.net", "/dns-query"),
    // AdGuard default and explicitly unfiltered endpoints.
    ("94.140.14.14", "dns.adguard-dns.com", "/dns-query"),
    ("94.140.15.15", "dns.adguard-dns.com", "/dns-query"),
    ("94.140.14.140", "unfiltered.adguard-dns.com", "/dns-query"),
    ("94.140.14.141", "unfiltered.adguard-dns.com", "/dns-query"),
    // Independent privacy-focused anycast/single-site operators.
    ("194.242.2.2", "dns.mullvad.net", "/dns-query"),
    ("185.222.222.222", "dns.sb", "/dns-query"),
    ("45.11.45.11", "dns.sb", "/dns-query"),
    ("76.76.2.0", "p0.freedns.controld.com", "/dns-query"),
    ("86.54.11.100", "unfiltered.joindns4.eu", "/dns-query"),
    ("88.198.92.222", "doh.libredns.gr", "/dns-query"),
    ("176.9.93.198", "dnsforge.de", "/dns-query"),
    ("5.2.75.75", "doh.nl.ahadns.net", "/dns-query"),
];

pub(super) fn doh_pool() -> &'static Vec<hickory_resolver::TokioResolver> {
    static POOL: OnceLock<Vec<hickory_resolver::TokioResolver>> = OnceLock::new();
    POOL.get_or_init(|| {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;
        use std::sync::Arc;

        DOH_PROVIDERS
            .iter()
            .filter_map(|(ip, server_name, path)| {
                let ip = ip.parse::<IpAddr>().ok()?;
                let nameserver =
                    NameServerConfig::https(ip, Arc::from(*server_name), Some(Arc::from(*path)));
                hickory_resolver::TokioResolver::builder_with_config(
                    ResolverConfig::from_parts(None, vec![], vec![nameserver]),
                    TokioRuntimeProvider::default(),
                )
                .build()
                .ok()
            })
            .collect()
    })
}

/// Cap on concurrent DoH lookups. Each one opens its own TLS session to a
/// provider, so this bounds sockets rather than answers.
pub(super) fn doh_slots() -> &'static std::sync::Arc<Semaphore> {
    static SLOTS: OnceLock<std::sync::Arc<Semaphore>> = OnceLock::new();
    SLOTS.get_or_init(|| std::sync::Arc::new(Semaphore::new(64)))
}

/// How many providers are raced for one hostname before widening.
///
/// Racing the whole list per hostname is affordable for a handful of bridges
/// and ruinous for hundreds: 425 webtunnel hosts against 18 providers is 7650
/// lookups queued behind [`doh_slots`], each able to hold its permit for
/// [`DOH_PROVIDER_TIMEOUT`], while one bridge waits only
/// [`MIN_DNS_RESOLVE_TIMEOUT`] for its answer. Later bridges then failed DNS
/// having never been asked, and were recorded as dead bridges.
pub(super) const DOH_FANOUT: usize = 4;

/// Waves of [`DOH_FANOUT`] providers tried for one hostname before giving up.
///
/// Two waves keep the worst case at `2 * DOH_PROVIDER_TIMEOUT`, inside the DNS
/// budget. Giving up on eight providers would be premature if the order were
/// arbitrary, but [`doh_order`] puts the ones answering on this network first,
/// so a wave is a considered choice rather than the head of a fixed list.
pub(super) const DOH_MAX_WAVES: usize = 2;

/// Per-provider bound on one DoH lookup, so a blocked or black-holed provider
/// releases its [`doh_slots`] permit promptly instead of pinning it for the
/// caller's entire DNS budget.
pub(super) const DOH_PROVIDER_TIMEOUT: Duration = Duration::from_secs(4);

/// Overall bound on one hostname's DoH wave search (including permit waits
/// and all waves), strictly shorter than `MIN_DNS_RESOLVE_TIMEOUT` (15 s) so
/// blackholed DoH still leaves budget for stale, persisted, and system fallbacks.
pub(super) const DOH_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// One remembered resolution and the moment it stops being trustworthy.
///
/// An empty address list is a remembered *failure*: worth keeping, because a
/// bridge list points several lines at the same fronting host and a name that
/// nobody could resolve a moment ago is not worth eight more provider queries
/// in the same round.
#[derive(Clone)]
pub(super) struct CachedAnswer {
    pub(super) addrs: Vec<IpAddr>,
    pub(super) expires_at: Instant,
    /// Wall-clock time the answer was actually obtained (or the failure
    /// recorded), set once at insert. `expires_at` is monotonic and cannot
    /// survive a save; persistence needs the ORIGINAL resolution moment so a
    /// periodic save cannot re-stamp a long-expired entry into looking
    /// freshly resolved (TS5-04).
    pub(super) resolved_at_unix: u64,
    pub(super) generation: u64,
    pub(super) version: u64,
}

/// Floor on how long an answer is kept.
///
/// Fronting hosts sit behind CDNs that publish 20-30 second TTLs. Honouring
/// those literally would re-resolve hundreds of names every round and rebuild
/// the very lookup storm the narrow fan-out exists to prevent; a minute is
/// still short next to the re-probe interval.
pub(super) const DNS_MIN_TTL: Duration = Duration::from_secs(60);

/// Ceiling on how long an answer is kept, whatever the record claims. A
/// webtunnel bridge that moves to a new address has to become reachable again
/// without waiting for the process to restart.
pub(super) const DNS_MAX_TTL: Duration = Duration::from_secs(30 * 60);

/// How long a failed resolution is remembered. Long enough to cover the
/// duplicate hostnames inside one round, short enough that a passing DoH
/// outage cannot keep a host unresolvable into the next one.
pub(super) const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(120);

/// Bound on remembered hosts. The pool churns as sources refresh, and entries
/// for bridges that have left it should not accumulate for the life of a VPN
/// session.
pub(super) const DNS_CACHE_CAP: usize = 2048;

/// How long an expired (but not overwritten) positive answer stays eligible
/// as a last-resort fallback once every DoH provider is unreachable.
///
/// Far longer than [`DNS_MAX_TTL`] on purpose: a fully unreachable resolver
/// pool is evidence about the *network*, not about whether the bridge moved.
/// A self-hosted webtunnel bridge is far more likely to still be listening at
/// the same address after a few hours of DoH being down than to have both
/// moved AND had DoH recover in that same window. Never served in place of a
/// fresh lookup -- see [`stale_fallback_answer`].
pub(super) const DNS_STALE_FALLBACK_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Cache of DoH resolutions, positive and negative.
///
/// A bridge list routinely points many bridge lines at a handful of fronting
/// hosts, and every probe round re-resolves the same names. Each miss costs a
/// full TLS session to a DoH provider, so caching removes the bulk of the
/// resolution work from any round after the first.
pub(super) fn doh_cache() -> &'static std::sync::Mutex<HashMap<String, CachedAnswer>> {
    static CACHE: OnceLock<std::sync::Mutex<HashMap<String, CachedAnswer>>> = OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// What the cache knows about a hostname right now.
#[cfg(test)]
pub(super) enum CacheHit {
    /// Addresses still inside their TTL.
    Addrs(Vec<IpAddr>),
    /// Resolution failed recently; skip the providers and move on.
    Unresolvable,
}

/// Whether a live cache entry is still fresh (within TTL) or at least
/// recent enough (within the stale-fallback window) to be trusted -- the
/// SAME predicate `cached_doh_answer`/`stale_fallback_answer` effectively
/// apply, reused here so export/priority decisions cannot disagree with
/// what would actually be served live (TS5-04).
pub(super) fn live_entry_is_usable(entry: &CachedAnswer, now: Instant) -> bool {
    entry.expires_at > now || now.duration_since(entry.expires_at) <= DNS_STALE_FALLBACK_WINDOW
}

/// TS8-01: unconditional (non-generation-gated) publish. Production callers
/// now go through [`remember_doh_answer_if_generation`] instead; this stays
/// only as the direct-seeding primitive tests use.
#[cfg(test)]
pub(super) fn remember_doh_answer(host: &str, ips: &[IpAddr], valid_for: Duration) {
    let ttl = valid_for.clamp(DNS_MIN_TTL, DNS_MAX_TTL);
    store_cached(
        host,
        CachedAnswer {
            addrs: ips.to_vec(),
            expires_at: Instant::now() + ttl,
            resolved_at_unix: now_unix(),
            generation: 0,
            version: 0,
        },
    );
}

/// TS8-01: unconditional (non-generation-gated) publish. Production callers
/// now go through [`remember_doh_failure_if_generation`] instead; this stays
/// only as the direct-seeding primitive tests use.
#[cfg(test)]
pub(super) fn remember_doh_failure(host: &str) {
    store_cached(
        host,
        CachedAnswer {
            addrs: Vec::new(),
            expires_at: Instant::now() + DNS_NEGATIVE_TTL,
            resolved_at_unix: now_unix(),
            generation: 0,
            version: 0,
        },
    );
}

/// TS8-01: generation-gated twin of [`remember_doh_answer`] for publishers
/// that captured the network generation before their lookup started.
/// Returns false (and writes nothing) when the generation changed under
/// the lookup.
#[cfg(test)]
pub(super) fn remember_doh_answer_if_generation(
    host: &str,
    ips: &[IpAddr],
    valid_for: Duration,
    expected_gen: u64,
) -> bool {
    remember_doh_answer_if_generation_observed(host, ips, valid_for, expected_gen).is_some()
}

pub(super) fn remember_doh_answer_if_generation_observed(
    host: &str,
    ips: &[IpAddr],
    valid_for: Duration,
    expected_gen: u64,
) -> Option<super::probe::dns_invalidation::CacheIdentity> {
    let ttl = valid_for.clamp(DNS_MIN_TTL, DNS_MAX_TTL);
    store_cached_if_generation_observed(
        host,
        CachedAnswer {
            addrs: ips.to_vec(),
            expires_at: Instant::now() + ttl,
            resolved_at_unix: now_unix(),
            generation: 0,
            version: 0,
        },
        expected_gen,
    )
}

/// TS8-01: generation-gated twin of [`remember_doh_failure`]. Returns false
/// when the generation changed under the lookup or a fresh positive answer
/// already won the same-generation race.
pub(super) fn remember_doh_failure_if_generation(host: &str, expected_gen: u64) -> bool {
    // Keep this gate under the same cache mutex as the generation check and
    // insert. Otherwise a late negative result can overwrite a positive
    // result published by a newer lookup in this generation.
    #[cfg(test)]
    super::dns_publish_pause::pre_publish_pause();
    let mut cache = doh_cache().lock().unwrap_or_else(|p| p.into_inner());
    #[cfg(test)]
    super::dns_publish_pause::critical_section_pause();
    if DNS_NETWORK_GENERATION.load(AtomicOrdering::SeqCst) != expected_gen {
        return false;
    }
    if cache.get(host).is_some_and(|entry| {
        entry.generation == expected_gen
            && !entry.addrs.is_empty()
            && entry.expires_at > Instant::now()
    }) {
        return false;
    }
    insert_capped(
        &mut cache,
        host,
        CachedAnswer {
            addrs: Vec::new(),
            expires_at: Instant::now() + DNS_NEGATIVE_TTL,
            resolved_at_unix: now_unix(),
            generation: 0,
            version: 0,
        },
    );
    true
}

/// TS8-01: unconditional (non-generation-gated) insert. Production callers
/// now go through [`store_cached_if_generation`] instead; this stays only
/// as the direct-seeding primitive tests use.
#[cfg(test)]
pub(super) fn store_cached(host: &str, answer: CachedAnswer) {
    let mut cache = doh_cache().lock().unwrap_or_else(|p| p.into_inner());
    insert_capped(&mut cache, host, answer);
}

/// Shared tail of [`store_cached`] and [`store_cached_if_generation`]:
/// cap-check + eviction + insert, run under the caller's already-held
/// `doh_cache()` guard. Never locks on its own.
fn insert_capped(cache: &mut HashMap<String, CachedAnswer>, host: &str, answer: CachedAnswer) {
    let mut answer = answer;
    answer.generation = DNS_NETWORK_GENERATION.load(AtomicOrdering::SeqCst);
    answer.version = next_cache_version();
    if cache.len() >= DNS_CACHE_CAP {
        let now = Instant::now();
        // Sweep by the fallback window, not the TTL itself -- an expired-but-
        // still-fallback-eligible entry must survive cap pressure, or
        // `stale_fallback_answer` loses exactly the answers it exists for.
        cache.retain(|_, entry| entry.expires_at + DNS_STALE_FALLBACK_WINDOW > now);
        if cache.len() >= DNS_CACHE_CAP {
            // Still full: shed the ones closest to falling out of the
            // fallback window, which have the least left to give.
            let mut by_expiry: Vec<(String, Instant)> = cache
                .iter()
                .map(|(host, entry)| (host.clone(), entry.expires_at))
                .collect();
            by_expiry.sort_by_key(|(_, expires_at)| *expires_at);
            for (host, _) in by_expiry.into_iter().take(DNS_CACHE_CAP / 4) {
                cache.remove(&host);
            }
        }
    }
    cache.insert(host.to_owned(), answer);
}

pub(super) fn store_cached_if_generation_observed(
    host: &str,
    answer: CachedAnswer,
    expected_gen: u64,
) -> Option<super::probe::dns_invalidation::CacheIdentity> {
    // TS9-01 seam: parked window = the mutex acquisition itself.
    #[cfg(test)]
    super::dns_publish_pause::pre_publish_pause();
    let mut cache = doh_cache().lock().unwrap_or_else(|p| p.into_inner());
    // TS10-01 seam (why: dns_publish_pause.rs): parks inside the critical section.
    #[cfg(test)]
    super::dns_publish_pause::critical_section_pause();
    if DNS_NETWORK_GENERATION.load(AtomicOrdering::SeqCst) != expected_gen {
        return None;
    }
    insert_capped(&mut cache, host, answer);
    Some(cache_identity(
        cache.get(host).expect("just inserted cache entry"),
    ))
}

/// TS7-06: bumped by [`flush_dns_cache`] BEFORE it clears anything, so a
/// lookup that started before a network change can neither share its
/// in-flight work with (or publish into) the post-flush world. In-flight
/// lookups key the registry with the generation they captured; the owner
/// re-checks the counter before caching its answer. TS8-01: that re-check
/// runs under the `doh_cache()` mutex -- the same lock `flush_dns_cache`
/// holds for bump+clear -- making the check and the insert atomic against a
/// flush.
pub(super) static DNS_NETWORK_GENERATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// TS17-03: held across [`flush_dns_cache`]'s WHOLE live→fallback
/// transition (bump generation + clear the live cache, then merge the
/// preserved answers into [`disk_fallback_store()`]) and, inside the
/// `snapshot_lock` section, by [`capture_persist_snapshots_with_generation`].
/// A save capture therefore sees either the pre-flush or the post-flush
/// state, never the window in which live is already cleared but the
/// fallback not yet merged -- there, two empty stores plus a freshly
/// allocated save generation used to publish an empty file whose
/// generation vetoed every older non-empty save (TS7-01/02 protocol).
///
/// Module-wide lock order (no ABBA cycle): `snapshot_lock` → this gate →
/// `doh_cache()`/`disk_fallback_store()` (leaf locks, never held together)
/// → `next_generation` (only under `snapshot_lock`) / `published_generation`
/// (only under `publish_lock`). Flush takes this gate first and never
/// touches `snapshot_lock`; a capture takes `snapshot_lock` first, then
/// this gate.
pub(super) fn flush_gate() -> &'static std::sync::Mutex<()> {
    static GATE: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    GATE.get_or_init(|| std::sync::Mutex::new(()))
}

/// Forget every live cached answer and every provider score, preserving usable
/// positive answers in the disk fallback store for the current session.
///
/// Both describe the network the device is attached to, not the bridges:
/// which resolver is reachable and which address a name maps to can both
/// change the moment the phone moves between mobile data and Wi-Fi. Carrying
/// the old answers across that boundary produces precisely the failure this
/// module exists to avoid — a live bridge dialled at an address that is no
/// longer right, and recorded as dead for it.
pub fn flush_dns_cache() {
    // TS7-06: bump the generation BEFORE clearing, so a caller starting
    // concurrently with this flush sees either the old generation with the
    // old cache still alive, or the new generation with the cache already
    // empty -- never the new generation still holding old answers.
    // TS8-01: the bump and the clear now happen under ONE holding of the
    // doh_cache() mutex -- the same mutex a generation-gated publish
    // (`store_cached_if_generation`) holds for its re-check+insert -- so the
    // old residual race (a flush completing between a publish's check and
    // its insert) is closed: whichever critical section grabs the lock
    // first finishes before the other starts, and the clear wipes anything
    // an earlier publish managed to insert. SeqCst: the counter is a
    // cross-thread publish signal participating in a three-way interleaving
    // (flush bump / lookup capture / publish-time re-check); a total order
    // keeps that reasoning simple and flushes are rare (once per network
    // change), so the fence costs nothing that matters. (Relaxed would also
    // be defensible -- the cache has its own mutex -- but SeqCst is the
    // conservative default.)
    // TS17-03: spans bump+clear AND the merges below; order and rationale
    // in flush_gate. In-memory only -- no file I/O under locks.
    let _transition = flush_gate().lock().unwrap_or_else(|p| p.into_inner());
    let preserved = {
        let mut cache = doh_cache().lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let preserved = cache
            .iter()
            .filter(|(_, entry)| !entry.addrs.is_empty() && live_entry_is_usable(entry, now))
            .map(|(host, entry)| {
                (
                    host.clone(),
                    PersistedAnswer {
                        addrs: entry.addrs.clone(),
                        resolved_at_unix: entry.resolved_at_unix,
                    },
                )
            })
            .collect::<Vec<_>>();
        DNS_NETWORK_GENERATION.fetch_add(1, AtomicOrdering::SeqCst);
        cache.clear();
        preserved
    }; // doh_cache() lock released before disk_fallback_store() is taken
       // TS17-03 test seam: parked in the live→fallback window (gate held,
       // doh_cache() NOT held) so tests can start a save right here.
    #[cfg(test)]
    super::dns_publish_pause::flush_merge_pause();
    for (host, entry) in preserved {
        merge_disk_fallback_entry(host, entry);
    }
    for slot in doh_scores() {
        slot.store(0, AtomicOrdering::Relaxed);
    }
    tracing::debug!("DNS cache and DoH provider scores cleared");
}

/// Running tally per provider: `+1` when it answers, `-1` when it does not.
///
/// Which providers are usable is a property of the network, not of the
/// hostname being looked up, so it is worth learning once and reusing. Without
/// this, every hostname pays the same timeouts against the same blocked
/// providers; with it, a censored provider sinks below the working ones after
/// the first few lookups of a round and the narrow fan-out above stays cheap.
pub(super) fn doh_scores() -> &'static Vec<AtomicI64> {
    static SCORES: OnceLock<Vec<AtomicI64>> = OnceLock::new();
    SCORES.get_or_init(|| doh_pool().iter().map(|_| AtomicI64::new(0)).collect())
}

/// Bound on the tally so a provider that worked all day cannot need an equally
/// long run of failures before the order reacts to it going dark.
pub(super) const DOH_SCORE_LIMIT: i64 = 8;

pub(super) fn note_doh_result(index: usize, answered: bool) {
    let Some(slot) = doh_scores().get(index) else {
        return;
    };
    let delta = if answered { 1 } else { -1 };
    // `try_update` is newer than our MSRV; `fetch_update` is its older name.
    #[allow(deprecated)]
    let _ = slot.fetch_update(
        AtomicOrdering::Relaxed,
        AtomicOrdering::Relaxed,
        |current| Some((current + delta).clamp(-DOH_SCORE_LIMIT, DOH_SCORE_LIMIT)),
    );
}

/// Provider indices, best-scoring first. Ties keep the declaration order, so
/// an untried pool resolves against the list as written.
pub(super) fn doh_order() -> Vec<usize> {
    let scores = doh_scores();
    let mut order: Vec<usize> = (0..scores.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(scores[i].load(AtomicOrdering::Relaxed)));
    order
}
