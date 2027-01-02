//! On-disk persistence of the bridge DNS fallback answers and hints.
//!
//! Split out of `dns.rs`, which owns the live DoH cache and provider scores:
//! this module holds the two disk-backed stores, the line format, and the
//! per-path save protocol.

use super::*;

use crate::dns::{doh_cache, flush_gate, live_entry_is_usable, DNS_STALE_FALLBACK_WINDOW};

/// Wall-clock-anchored answer for the on-disk last-known-good store.
/// `Instant` cannot survive a process restart (no fixed epoch); this uses
/// Unix time instead. Only ever consulted as an absolute last resort (see
/// [`disk_fallback_answer`]) -- below both a fresh DoH lookup and the
/// in-memory [`stale_fallback_answer`], never a substitute for either.
pub(super) struct PersistedAnswer {
    pub(super) addrs: Vec<IpAddr>,
    pub(super) resolved_at_unix: u64,
}

pub(super) fn disk_fallback_store() -> &'static std::sync::Mutex<HashMap<String, PersistedAnswer>> {
    static STORE: OnceLock<std::sync::Mutex<HashMap<String, PersistedAnswer>>> = OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Lines loaded from disk whose timestamp was more than
/// [`DNS_TIMESTAMP_FUTURE_TOLERANCE`] ahead of the wall clock (e.g. a device
/// booting with a slow clock). Never consulted by [`disk_fallback_answer`] or
/// [`crate::best_known_answer`], but retained so the next save does not erase
/// them before the clock catches up.
pub(super) fn deferred_future_dns_store(
) -> &'static std::sync::Mutex<HashMap<String, PersistedAnswer>> {
    static STORE: OnceLock<std::sync::Mutex<HashMap<String, PersistedAnswer>>> = OnceLock::new();
    STORE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

#[cfg(test)]
thread_local! {
    static TEST_NOW_UNIX: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Fix the clock of this thread until the guard drops.
#[cfg(test)]
pub(crate) fn set_test_now_unix(now: u64) -> impl Drop {
    struct Reset(Option<u64>);
    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_NOW_UNIX.with(|cell| cell.set(self.0));
        }
    }
    Reset(TEST_NOW_UNIX.with(|cell| cell.replace(Some(now))))
}

#[cfg(test)]
pub(crate) fn with_test_now_unix<R>(now: u64, f: impl FnOnce() -> R) -> R {
    let _reset = set_test_now_unix(now);
    f()
}

pub(super) fn now_unix() -> u64 {
    #[cfg(test)]
    if let Some(now) = TEST_NOW_UNIX.with(std::cell::Cell::get) {
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// How far into the future a wall-clock stamp may sit and still be
/// believed, enforced at both parse entry points
/// ([`parse_persisted_line`], [`parse_dns_hint_line`]).
///
/// Stamps arrive from other devices and unsigned channels (a scanned QR
/// hint), so they carry whatever the sender's clock said. A little skew is
/// ordinary: NTP convergence after a cold boot, a sender a minute or two
/// ahead. Anything further is a mis-set clock or a forged stamp -- and a
/// future stamp is doubly toxic if accepted: age reads as
/// `now.saturating_sub(stamp)`, i.e. zero while the stamp stays ahead of
/// the clock, and the recency merge keeps the larger stamp, so it would
/// beat every honestly-stamped entry forever. Five minutes comfortably
/// covers real clock skew while making an abused stamp's leverage
/// negligible next to the day-long [`DNS_STALE_FALLBACK_WINDOW`].
pub(super) const DNS_TIMESTAMP_FUTURE_TOLERANCE: Duration = Duration::from_secs(5 * 60);

/// Whether `resolved_at_unix` lies further ahead than clock-skew tolerance
/// allows. Such a stamp is rejected at parse time, so it never enters the
/// store, never wins the recency merge, and never reads as unexpiring in
/// [`disk_fallback_answer`].
pub(super) fn stamp_beyond_future_tolerance(resolved_at_unix: u64) -> bool {
    resolved_at_unix.saturating_sub(now_unix()) > DNS_TIMESTAMP_FUTURE_TOLERANCE.as_secs()
}

/// One line per host: `host\tip1,ip2,...\tresolved_at_unix`. Plain text,
/// matching this codebase's other file-based persistence (e.g. the
/// active-bridges file) rather than pulling in a serialization dependency
/// for a handful of fields.
pub(super) fn format_persisted_line(host: &str, entry: &PersistedAnswer) -> String {
    use std::fmt::Write as _;

    // One growing String instead of a Vec<String> per address list: the
    // persist path formats every exported entry on every save.
    let mut line = String::with_capacity(host.len() + 24 + entry.addrs.len() * 16);
    line.push_str(host);
    line.push('\t');
    for (index, addr) in entry.addrs.iter().enumerate() {
        if index > 0 {
            line.push(',');
        }
        let _ = write!(line, "{addr}");
    }
    line.push('\t');
    let _ = write!(line, "{}", entry.resolved_at_unix);
    line
}

fn format_persisted_contents(mut snapshots: Vec<PersistSnapshot>) -> (String, u64) {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    snapshots.sort_by(|a, b| a.host.cmp(&b.host));
    let mut contents = String::new();
    for snapshot in snapshots {
        if !contents.is_empty() {
            contents.push('\n');
        }
        contents.push_str(&format_persisted_line(
            &snapshot.host,
            &PersistedAnswer {
                addrs: snapshot.addrs,
                resolved_at_unix: snapshot.resolved_at_unix,
            },
        ));
    }
    let mut hasher = DefaultHasher::new();
    contents.hash(&mut hasher);
    (contents, hasher.finish())
}

/// Parser for one persisted line without the future-stamp check: `None` only
/// for malformed lines or an empty address list.
pub(super) fn parse_persisted_line_raw(line: &str) -> Option<(String, PersistedAnswer)> {
    let mut parts = line.splitn(3, '\t');
    let host = parts.next()?.to_owned();
    let addrs: Vec<IpAddr> = parts
        .next()?
        .split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    let resolved_at_unix: u64 = parts.next()?.trim().parse().ok()?;
    if addrs.is_empty() {
        return None;
    }
    Some((
        host,
        PersistedAnswer {
            addrs,
            resolved_at_unix,
        },
    ))
}

/// Inverse of [`format_persisted_line`]; `None` for any malformed line,
/// including one whose `resolved_at_unix` sits further ahead than
/// [`DNS_TIMESTAMP_FUTURE_TOLERANCE`] allows -- callers treat `None` as
/// "skip line".
pub(super) fn parse_persisted_line(line: &str) -> Option<(String, PersistedAnswer)> {
    let (host, entry) = parse_persisted_line_raw(line)?;
    if stamp_beyond_future_tolerance(entry.resolved_at_unix) {
        return None;
    }
    Some((host, entry))
}

/// A future-dated line becomes an ordinary remembered address once the clock
/// reaches its date.
pub(crate) fn promote_due_deferred_entries() {
    let due: Vec<(String, PersistedAnswer)> = {
        let mut deferred = deferred_future_dns_store()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let hosts: Vec<String> = deferred
            .iter()
            .filter(|(_, entry)| !stamp_beyond_future_tolerance(entry.resolved_at_unix))
            .map(|(host, _)| host.clone())
            .collect();
        hosts
            .into_iter()
            .filter_map(|host| deferred.remove(&host).map(|entry| (host, entry)))
            .collect()
    };
    for (host, entry) in due {
        merge_disk_fallback_entry(host, entry);
    }
}

fn merge_deferred_future_entry(host: String, entry: PersistedAnswer) {
    let mut store = deferred_future_dns_store()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let keep_existing = store
        .get(&host)
        .is_some_and(|existing| existing.resolved_at_unix >= entry.resolved_at_unix);
    if !keep_existing {
        store.insert(host, entry);
    }
}

/// Insert `entry` for `host` unless the store already holds a strictly newer
/// one. Shared by every writer of `disk_fallback_store` (the on-disk loader
/// and imported [`DnsHint`]s via [`seed_disk_fallback`]) so the two can race
/// in any order without either clobbering a more recent answer the other
/// already knows about.
pub(super) fn merge_disk_fallback_entry(host: String, entry: PersistedAnswer) {
    let entry_stamp = entry.resolved_at_unix;
    {
        let mut store = disk_fallback_store()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let keep_existing = store
            .get(&host)
            .is_some_and(|existing| existing.resolved_at_unix >= entry.resolved_at_unix);
        if !keep_existing {
            store.insert(host.clone(), entry);
        }
    }
    let mut deferred = deferred_future_dns_store()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if deferred
        .get(&host)
        .is_some_and(|existing| existing.resolved_at_unix <= entry_stamp)
    {
        deferred.remove(&host);
    }
}

/// Load last-known-good answers for use after live and stale DoH lookups fail.
/// Missing or malformed files are ignored; live-cache flushes leave this store
/// intact so a network change cannot erase the cold-start fallback.
pub fn load_persisted_dns_cache(path: &std::path::Path) {
    if let Some(file_name) = path.file_name().and_then(|name| name.to_str()) {
        persist_lock::cleanup_temp_files_with(path, |name| {
            is_legacy_persist_temp_name(name, file_name)
        });
    }
    let Ok(data) = std::fs::read_to_string(path) else {
        return;
    };
    let mut loaded = 0usize;
    for line in data.lines() {
        if let Some((host, entry)) = parse_persisted_line(line) {
            merge_disk_fallback_entry(host, entry);
            loaded += 1;
        } else if let Some((host, entry)) = parse_persisted_line_raw(line) {
            if stamp_beyond_future_tolerance(entry.resolved_at_unix) {
                merge_deferred_future_entry(host, entry);
            }
        }
    }
    tracing::debug!(loaded, path = %path.display(), "loaded persisted DNS fallback cache");
}

/// Async counterpart of [`load_persisted_dns_cache`]: the disk read and the
/// reader-side temp sweep it performs are blocking file I/O, so they run on
/// Tokio's blocking pool and never on an async worker (TS19-01). Best-effort
/// like the sync version; a blocking job that fails to join is logged and
/// otherwise ignored, exactly as an unreadable file would be.
pub async fn load_persisted_dns_cache_async(path: &std::path::Path) {
    let path = path.to_owned();
    let join = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        note_dns_load_thread();
        load_persisted_dns_cache(&path);
    })
    .await;
    if let Err(error) = join {
        tracing::debug!(%error, "persisted DNS fallback load task failed");
    }
}

/// TS19-01 seam: which thread actually executed the load. Comparing it with
/// the caller's thread is what makes "ran off the async worker" observable:
/// an inline call necessarily runs on the caller's thread (there is no
/// `.await` between), a `spawn_blocking` one cannot. Tokio's own
/// `task::try_id()` is NOT a usable discriminator here — `spawn_blocking`
/// wraps the closure in a `BlockingTask` future that is polled as a real
/// task, so a task id is present on both sides.
#[cfg(test)]
static DNS_LOAD_THREAD: std::sync::Mutex<Option<std::thread::ThreadId>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
fn note_dns_load_thread() {
    *DNS_LOAD_THREAD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(std::thread::current().id());
}

/// The thread that ran the load, if one has been recorded yet.
#[cfg(test)]
pub(crate) fn dns_load_thread_recorded() -> Option<std::thread::ThreadId> {
    *DNS_LOAD_THREAD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Persist the union of usable live answers and unexpired disk fallbacks.
/// Original timestamps are retained so periodic saves cannot rejuvenate data;
/// failures and expired entries never displace a usable fallback. Snapshot and
/// publication generations serialize overlapping saves and prevent rollback.
/// Formatting and I/O run on Tokio's blocking pool.
pub async fn save_persisted_dns_cache(path: &std::path::Path) -> std::io::Result<()> {
    save_persisted_dns_cache_with_writer(path, |temp, contents| temp.write_all(contents.as_bytes()))
        .await
}

/// Recogniser for the PRE-persist-lock temp format `{file}.{pid}.{gen}.tmp`
/// (no leading dot) written by older versions. Pure migration sweep: current
/// writers never produce this shape again, so any such file is a leftover;
/// the lock discipline in `cleanup_temp_files_with` still refuses to delete
/// one if something actually holds it.
fn is_legacy_persist_temp_name(entry_name: &str, target_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix(target_name) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix('.') else {
        return false;
    };
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 3 || parts[2] != "tmp" {
        return false;
    }
    parts[0].parse::<u32>().is_ok() && parts[1].parse::<u64>().is_ok()
}

/// Testable save variant whose writer writes through the persist-lock temp
/// guard (the guard owns the temp file and removes it on error/drop).
pub(super) async fn save_persisted_dns_cache_with_writer(
    path: &std::path::Path,
    write: impl FnOnce(&mut persist_lock::TempFileGuard, &str) -> std::io::Result<()> + Send + 'static,
) -> std::io::Result<()> {
    let path = path.to_owned();
    let Some((contents, content_hash, gen)) = capture_persist_if_changed(&path) else {
        return Ok(());
    };
    tokio::task::spawn_blocking(move || {
        let mut temp = persist_lock::TempFileGuard::create(&path, gen)?;
        // On error the guard's Drop removes the temp file.
        write(&mut temp, &contents)?;
        // Sync the data BEFORE entering the publication critical section,
        // matching the old writer-closure-internal fsync ordering.
        temp.fsync()?;
        // Publication critical section: check-and-rename under the per-path
        // publish lock, so publications to one path are serialized. The
        // comparison is against the last ACTUALLY PUBLISHED generation, not
        // the last allocated one (TS7-02): a failed newer save must not
        // veto an older in-flight one, and skipping is only a success
        // because something at least as fresh as this snapshot genuinely
        // reached the disk.
        let state = persist_path_generation_slot(&path);
        let publish_guard = state.publish_lock.lock().unwrap_or_else(|p| p.into_inner());
        if gen
            <= *state
                .published_generation
                .lock()
                .unwrap_or_else(|p| p.into_inner())
        {
            // A snapshot at least as new as this one is already on disk;
            // publishing this (older or equal) one would be a rollback.
            drop(temp); // Drop removes the temp file.
            return Ok(());
        }
        // On error the moved guard's Drop removes the now-ownerless temp;
        // the original error is still returned.
        temp.rename_into_target()?;
        *state
            .published_generation
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = gen;
        *state
            .published_content_hash
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(content_hash);
        drop(publish_guard);
        Ok(())
    })
    .await
    .unwrap_or_else(|join_error| {
        Err(std::io::Error::other(format!(
            "bridge-probe DNS persist task panicked: {join_error}"
        )))
    })
}

/// The snapshot phase of a DNS-cache save, in ONE critical section: the
/// per-path snapshot gate is held across both store snapshots and the
/// generation allocation, so the returned number always reflects the age
/// of the captured data -- two overlapping saves to one path strictly
/// order their (snapshot, generation) pairs (TS7-01). The store locks are
/// leaf locks, taken only after the flush transition gate inside this
/// section (see `flush_gate` for the module-wide lock order).
fn capture_persist_snapshots_inner(
    path: &std::path::Path,
) -> (
    Vec<PersistSnapshot>,
    Vec<PersistSnapshot>,
    Vec<PersistSnapshot>,
    u64,
) {
    let state = persist_path_generation_slot(path);
    let _snapshot_guard = state
        .snapshot_lock
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    // TS17-03: gate across both store reads (order: snapshot_lock → gate).
    let _transition = flush_gate().lock().unwrap_or_else(|p| p.into_inner());
    promote_due_deferred_entries();
    let now_instant = Instant::now();
    let live_snapshot: Vec<PersistSnapshot> = {
        let cache = doh_cache().lock().unwrap_or_else(|p| p.into_inner());
        cache
            .iter()
            .filter(|(_, entry)| {
                !entry.addrs.is_empty() && live_entry_is_usable(entry, now_instant)
            })
            .map(|(host, entry)| PersistSnapshot {
                host: host.clone(),
                addrs: entry.addrs.clone(),
                resolved_at_unix: entry.resolved_at_unix,
            })
            .collect()
    }; // doh_cache() lock released -- only the raw snapshot is held from here on
       // TS17-03 test seam: parked holding snapshot_lock + the gate, NO store
       // locks, for the reverse-order (flush blocked behind a save) test.
    #[cfg(test)]
    super::dns_publish_pause::capture_pause();
    let mut seen_hosts: std::collections::HashSet<&str> =
        live_snapshot.iter().map(|s| s.host.as_str()).collect();
    let now = now_unix();
    let disk_snapshot: Vec<PersistSnapshot> = {
        let store = disk_fallback_store()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        store
            .iter()
            .filter(|(host, _)| !seen_hosts.contains(host.as_str()))
            .filter(|(_, entry)| {
                now.saturating_sub(entry.resolved_at_unix) <= DNS_STALE_FALLBACK_WINDOW.as_secs()
            })
            .map(|(host, entry)| PersistSnapshot {
                host: host.clone(),
                addrs: entry.addrs.clone(),
                resolved_at_unix: entry.resolved_at_unix,
            })
            .collect()
    }; // disk_fallback_store() lock released -- no store locks held from here on
    seen_hosts.extend(disk_snapshot.iter().map(|s| s.host.as_str()));
    let future_snapshot: Vec<PersistSnapshot> = {
        let store = deferred_future_dns_store()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        store
            .iter()
            .filter(|(host, entry)| {
                !seen_hosts.contains(host.as_str())
                    && stamp_beyond_future_tolerance(entry.resolved_at_unix)
            })
            .map(|(host, entry)| PersistSnapshot {
                host: host.clone(),
                addrs: entry.addrs.clone(),
                resolved_at_unix: entry.resolved_at_unix,
            })
            .collect()
    }; // deferred_future_dns_store() lock released
    let mut allocated = state
        .next_generation
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    *allocated += 1;
    let gen = *allocated;
    (live_snapshot, disk_snapshot, future_snapshot, gen)
}

fn capture_persist_if_changed(path: &std::path::Path) -> Option<(String, u64, u64)> {
    let (live, disk, future, gen) = capture_persist_snapshots_inner(path);
    let combined = live.into_iter().chain(disk).chain(future).collect();
    let (contents, content_hash) = format_persisted_contents(combined);
    let state = persist_path_generation_slot(path);
    let _publish = state.publish_lock.lock().unwrap_or_else(|p| p.into_inner());
    if *state
        .published_content_hash
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        == Some(content_hash)
    {
        // The file already holds this content: an older save still in flight
        // must not replace it.
        let mut published = state
            .published_generation
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *published = (*published).max(gen);
        return None;
    }
    Some((contents, content_hash, gen))
}

#[cfg(test)]
pub(super) fn capture_persist_snapshots_with_generation(
    path: &std::path::Path,
) -> (Vec<PersistSnapshot>, Vec<PersistSnapshot>, u64) {
    let (live, disk, _future, gen) = capture_persist_snapshots_inner(path);
    (live, disk, gen)
}

/// Per-path save state. `snapshot_lock` gates ONE critical section that
/// captures both snapshots AND allocates the generation number, so the
/// number always orders captures by the age of their data (a call can
/// never hold an older snapshot under a newer number). `publish_lock`
/// gates the check-and-rename publication section and guards
/// `published_generation` -- the last generation ACTUALLY renamed onto
/// the final path, not merely allocated. Both counters are mutex-guarded
/// because the state is shared as an `Arc`; each counter mutex is only
/// ever locked while its own gate (`snapshot_lock` / `publish_lock`) is
/// held -- never the other way around -- and the two gates are never
/// held together: capture finishes before any job exists, and a job only
/// ever takes `publish_lock`. The global store locks are only ever taken
/// inside the `snapshot_lock` section, after the flush transition gate
/// (see `flush_gate` for the module-wide lock order).
#[derive(Default)]
pub(super) struct PersistPathState {
    pub(super) snapshot_lock: std::sync::Mutex<()>,
    next_generation: std::sync::Mutex<u64>, // locked only under snapshot_lock
    published_generation: std::sync::Mutex<u64>, // locked only under publish_lock
    published_content_hash: std::sync::Mutex<Option<u64>>, // leaf lock: read before temp write, written under publish_lock
    pub(super) publish_lock: std::sync::Mutex<()>,
}

impl PersistPathState {
    /// Test-only handle to the capture gate, so tests can hold it and
    /// prove a concurrent capture blocks behind it.
    #[cfg(test)]
    pub(super) fn lock_snapshot_gate(&self) -> std::sync::MutexGuard<'_, ()> {
        self.snapshot_lock.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Registry of per-path save state, keyed by the caller-provided path. The
/// key space is closed (the config-provided persist path; one in
/// production), so the map cannot grow unboundedly.
static PERSIST_PATH_STATES: OnceLock<
    std::sync::Mutex<HashMap<std::path::PathBuf, std::sync::Arc<PersistPathState>>>,
> = OnceLock::new();

/// The state slot for `path`: lock the outer registry map, insert-or-get the
/// Arc, clone it, and drop the registry guard -- the outer mutex is never
/// held while an inner lock is taken.
pub(super) fn persist_path_generation_slot(
    path: &std::path::Path,
) -> std::sync::Arc<PersistPathState> {
    let registry = PERSIST_PATH_STATES.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut map = registry.lock().unwrap_or_else(|p| p.into_inner());
    map.entry(path.to_owned()).or_default().clone()
}

/// Raw data for one persisted line, cloned out from under a mutex so
/// formatting never runs while a lock is held.
#[derive(Debug)]
pub(super) struct PersistSnapshot {
    pub(super) host: String,
    pub(super) addrs: Vec<IpAddr>,
    pub(super) resolved_at_unix: u64,
}

/// Last-resort answer for `host` sourced from a previous run, once every DoH
/// provider AND the in-memory [`stale_fallback_answer`] have failed. Same
/// [`DNS_STALE_FALLBACK_WINDOW`] bound, measured from when the entry was
/// persisted rather than from an in-memory TTL expiry.
pub(super) fn disk_fallback_answer(host: &str) -> Option<Vec<IpAddr>> {
    promote_due_deferred_entries();
    let store = disk_fallback_store()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let entry = store.get(host)?;
    let age = now_unix().saturating_sub(entry.resolved_at_unix);
    if age > DNS_STALE_FALLBACK_WINDOW.as_secs() {
        return None;
    }
    Some(entry.addrs.clone())
}
