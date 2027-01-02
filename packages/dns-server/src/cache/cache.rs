//! Bounded, packet-aware DNS cache. Lock order: save gate, then entries.
//! Packet bytes and original timestamps are immutable; reads and shortened saves age a copy.
//! Persistence preserves the original resolution stamp and never changes live packets.

use std::borrow::{Borrow, Cow};
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query};
use hickory_proto::rr::RecordType;
use time::OffsetDateTime;

use crate::error::DnsServerError;
use crate::types::{cache_ttl, normalize_negative_soa_ttl, ResolvedAnswer};

#[path = "cache_disk.rs"]
mod disk;
#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;

/// Maximum number of cached query tuples.
pub const DNS_CACHE_CAP: usize = 4096;
const MAX_PACKET: usize = 65_535;
const SAVE_CLOCK_TOLERANCE: Duration = Duration::from_millis(1);
const MAX_PAYLOAD: usize = 16 * 1024 * 1024;

type IndexKey = (OffsetDateTime, u64);
type MonoKey = (Instant, u64);

/// Shared key so entries, ids and both expiry indexes point at one allocation.
#[derive(Clone, Debug)]
struct QueryKey(Arc<Query>);

impl PartialEq for QueryKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref() == other.0.as_ref()
    }
}

impl Eq for QueryKey {}

impl Hash for QueryKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_ref().hash(state);
    }
}

impl Borrow<Query> for QueryKey {
    fn borrow(&self) -> &Query {
        self.0.as_ref()
    }
}

/// Entries plus expiry indexes. IDs make the indexes independent of Query::Ord.
#[derive(Default)]
struct Entries {
    entries: HashMap<QueryKey, Entry>,
    wall_expiry: BTreeMap<IndexKey, QueryKey>,
    mono_expiry: BTreeMap<MonoKey, QueryKey>,
    payload_bytes: usize,
    next_id: u64,
    ids: HashMap<QueryKey, u64>,
    generation: u64,
    saved: Option<(std::path::PathBuf, u64, OffsetDateTime, Instant)>,
}

impl Entries {
    fn mark_changed(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    fn values(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    fn remove(&mut self, key: &Query) {
        let Some(entry) = self.entries.remove(key) else {
            return;
        };
        let id = self.ids.remove(key).expect("indexed entry");
        self.wall_expiry.remove(&(wall_deadline(&entry), id));
        self.mono_expiry.remove(&(mono_deadline(&entry), id));
        self.payload_bytes -= entry.packet.len();
        self.mark_changed();
    }

    // Admission removes any prior key before checking pressure.
    fn insert(&mut self, key: Query, entry: Entry) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.payload_bytes += entry.packet.len();
        let key = QueryKey(Arc::new(key));
        self.wall_expiry
            .insert((wall_deadline(&entry), id), key.clone());
        self.mono_expiry
            .insert((mono_deadline(&entry), id), key.clone());
        self.ids.insert(key.clone(), id);
        self.entries.insert(key, entry);
        self.mark_changed();
    }

    fn expire(&mut self, now: OffsetDateTime, instant: Instant) {
        while let Some((&(deadline, _), key)) = self.wall_expiry.first_key_value() {
            if deadline > now {
                break;
            }
            let key = key.0.clone();
            self.remove(&key);
        }
        while let Some((&(deadline, _), key)) = self.mono_expiry.first_key_value() {
            if deadline > instant {
                break;
            }
            let key = key.0.clone();
            self.remove(&key);
        }
    }

    // The minimum across all entries and both clocks is one of the two heads.
    fn earliest(&self, now: OffsetDateTime, instant: Instant) -> Option<&QueryKey> {
        let (&(wall, _), wall_key) = self.wall_expiry.first_key_value()?;
        let (&(mono, _), mono_key) = self.mono_expiry.first_key_value()?;
        let wall_left = wall_age(now, wall).unwrap_or_default();
        Some(if wall_left <= mono.saturating_duration_since(instant) {
            wall_key
        } else {
            mono_key
        })
    }

    fn hit(&mut self, query: &Query, now: OffsetDateTime, instant: Instant) -> Option<&Entry> {
        // Hickory hashes the FQDN flag. Borrow absolute wire queries and
        // normalize relative public queries exactly as on admission.
        let key = if query.name().is_fqdn() {
            Cow::Borrowed(query)
        } else {
            Cow::Owned(admitted_query(query))
        };
        let key = key.as_ref();
        let entry = self.entries.get(key)?;
        let age = entry.age(now, instant);
        if age >= entry.ttl {
            self.remove(key);
            return None;
        }
        // Retain the greatest observed age even if wall time jumps back.
        // Ordinary monotonic aging already follows the original deadline.
        let old = mono_deadline(entry);
        let deadline = instant.max(entry.admitted) + (entry.ttl - age);
        let entry = self.entries.get_mut(key)?;
        if deadline < old {
            let id = self.ids[key];
            let indexed = self.mono_expiry.remove(&(old, id)).expect("indexed entry");
            entry.initial_age = age;
            entry.admitted = instant.max(entry.admitted);
            self.mono_expiry.insert((deadline, id), indexed);
            self.generation = self.generation.wrapping_add(1);
        }
        Some(entry)
    }
}

fn wall_deadline(entry: &Entry) -> OffsetDateTime {
    entry.resolved_at + entry.ttl
}

fn mono_deadline(entry: &Entry) -> Instant {
    entry.admitted + entry.ttl.saturating_sub(entry.initial_age)
}

fn admitted_query(query: &Query) -> Query {
    let mut key = query.clone();
    key.name.set_fqdn(true);
    key
}

#[derive(Clone)]
struct Entry {
    packet: Arc<[u8]>,
    ttl: Duration,
    resolved_at: OffsetDateTime,
    admitted: Instant,
    initial_age: Duration,
}

impl Entry {
    fn age(&self, now: OffsetDateTime, instant: Instant) -> Duration {
        self.initial_age
            .saturating_add(instant.saturating_duration_since(self.admitted))
            .max(wall_age(self.resolved_at, now).unwrap_or_default())
    }

    fn remaining(&self, now: OffsetDateTime, instant: Instant) -> Duration {
        self.ttl.saturating_sub(self.age(now, instant))
    }
}

fn age_message(query: &Query, message: &mut Message, seconds: u32) {
    normalize_negative_soa_ttl(query, message);
    for record in message
        .answers
        .iter_mut()
        .chain(&mut message.authorities)
        .chain(&mut message.additionals)
    {
        if record.record_type() != RecordType::OPT {
            record.decrement_ttl(seconds);
        }
    }
}

fn age_packet(packet: &[u8], seconds: u32) -> Option<Arc<[u8]>> {
    let mut message = Message::from_vec(packet).ok()?;
    let query = message.queries.first()?.clone();
    age_message(&query, &mut message, seconds);
    let encoded = message.to_vec().ok()?;
    if encoded.len() > MAX_PACKET {
        return None;
    }
    let decoded = Message::from_vec(&encoded).ok()?;
    if decoded != message || !record_ttls(&decoded).eq(record_ttls(&message)) {
        return None;
    }
    Some(encoded.into())
}

fn record_ttls(message: &Message) -> impl Iterator<Item = u32> + '_ {
    message
        .answers
        .iter()
        .chain(&message.authorities)
        .chain(&message.additionals)
        .map(|record| record.ttl)
}

fn saved_clock_covers(
    saved_wall: OffsetDateTime,
    saved_instant: Instant,
    now: OffsetDateTime,
    instant: Instant,
) -> bool {
    wall_age(saved_wall, now).is_some_and(|wall_elapsed| {
        wall_elapsed.saturating_add(SAVE_CLOCK_TOLERANCE)
            >= instant.saturating_duration_since(saved_instant)
    })
}

fn wall_age(stamp: OffsetDateTime, now: OffsetDateTime) -> Option<Duration> {
    Duration::try_from(now - stamp).ok()
}

/// Test-only handshake that parks a save worker while it owns its permit.
#[cfg(test)]
struct SaveSeam {
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

/// Thread-safe cache keyed by case-insensitive DNS name, type and class.
/// Evicts soonest-expiring entries under count or aggregate packet-byte pressure.
/// Saves are serialized per instance, including after cancellation of the caller.
/// DEVIATION from RFC 2308 §5: NXDOMAIN is kept per type as required by the
/// shared packet-cache contract, rather than reused across all query types.
pub struct DnsCache {
    entries: Arc<Mutex<Entries>>,
    save_lock: Arc<tokio::sync::Mutex<()>>,
    #[cfg(test)]
    save_seam: Arc<Mutex<Option<SaveSeam>>>,
}

impl DnsCache {
    /// Construct an empty cache.
    pub fn new() -> Self {
        Self::from_entries(Entries::default())
    }

    fn from_entries(entries: Entries) -> Self {
        Self {
            entries: Arc::new(Mutex::new(entries)),
            save_lock: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            save_seam: Arc::new(Mutex::new(None)),
        }
    }

    /// Return a fresh packet copy with aged ordinary RR TTLs (never OPT).
    /// `ttl` is the remaining lifetime; `resolved_at` is this copy's age epoch.
    /// Transport owners must replace transaction ID/question and adapt EDNS.
    pub fn get(&self, query: &Query) -> Option<ResolvedAnswer> {
        self.get_at(query, OffsetDateTime::now_utc(), Instant::now())
    }

    fn get_at(
        &self,
        query: &Query,
        now: OffsetDateTime,
        instant: Instant,
    ) -> Option<ResolvedAnswer> {
        let entry = lock_entries(&self.entries)
            .hit(query, now, instant)?
            .clone();
        let age = entry.age(now, instant);
        let mut message = Message::from_vec(&entry.packet).ok()?;
        let seconds = u32::try_from(age.as_secs()).unwrap_or(u32::MAX);
        age_message(query, &mut message, seconds);
        Some(ResolvedAnswer {
            message,
            ttl: entry.ttl.saturating_sub(age),
            resolved_at: now,
        })
    }

    pub(crate) fn remaining_ttl(&self, query: &Query) -> Option<Duration> {
        let now = OffsetDateTime::now_utc();
        let instant = Instant::now();
        let mut state = lock_entries(&self.entries);
        Some(state.hit(query, now, instant)?.remaining(now, instant))
    }

    /// Admit only useful NOERROR or SOA-backed NXDOMAIN/NODATA packets.
    /// Caller TTL can shorten, but cannot extend, the packet's DNS lifetime.
    pub fn insert(&self, query: &Query, answer: &ResolvedAnswer) {
        self.insert_at(query, answer, OffsetDateTime::now_utc(), Instant::now());
    }

    fn insert_at(
        &self,
        query: &Query,
        answer: &ResolvedAnswer,
        now: OffsetDateTime,
        instant: Instant,
    ) {
        if crate::doh_client::is_onion(query) {
            return;
        }
        let Some(policy_ttl) = cache_ttl(query, &answer.message) else {
            return;
        };
        let ttl = answer.ttl.min(policy_ttl);
        let Some(initial_age) = wall_age(answer.resolved_at, now) else {
            return;
        };
        if ttl <= initial_age {
            return;
        }
        let Ok(packet) = answer.message.to_vec() else {
            return;
        };
        if packet.len() > MAX_PACKET {
            return;
        }
        // Encoding must not silently truncate the packet at the encoder limit.
        let Ok(decoded) = Message::from_vec(&packet) else {
            return;
        };
        // Message has no stored header counts. Its derived equality does,
        // however, delegate to Record equality, which intentionally ignores
        // TTL (RFC 2136). Verify TTLs separately as part of packet fidelity.
        if decoded != answer.message || !record_ttls(&decoded).eq(record_ttls(&answer.message)) {
            return;
        }
        let entry = Entry {
            packet: packet.into(),
            ttl,
            resolved_at: answer.resolved_at,
            admitted: instant,
            initial_age,
        };
        admit(
            &mut lock_entries(&self.entries),
            admitted_query(query),
            entry,
            now,
            instant,
        );
    }

    /// Number of remembered tuples, including not-yet-swept expired entries.
    pub fn len(&self) -> usize {
        lock_entries(&self.entries).len()
    }

    /// Whether no query tuples are remembered.
    pub fn is_empty(&self) -> bool {
        lock_entries(&self.entries).is_empty()
    }

    /// Best-effort bounded disk read and validation on the blocking pool.
    pub async fn load(path: &Path) -> Self {
        let path = path.to_owned();
        Self::from_entries(
            tokio::task::spawn_blocking(move || {
                disk::load(&path, OffsetDateTime::now_utc(), Instant::now())
            })
            .await
            .unwrap_or_default(),
        )
    }

    /// Save a packet snapshot with its original resolution stamp on the blocking pool.
    /// A shortened persisted lease also ages the snapshot's ordinary RR TTLs.
    /// cancel-safe: publication already scheduled continues if the caller drops
    /// this future. The worker owns the save permit until rename completes, so
    /// cancellation cannot let an older snapshot overwrite a newer save.
    pub async fn save(&self, path: &Path) -> Result<(), DnsServerError> {
        self.save_with_clock(path, || (OffsetDateTime::now_utc(), Instant::now()))
            .await
    }

    async fn save_with_clock(
        &self,
        path: &Path,
        clock: impl FnOnce() -> (OffsetDateTime, Instant) + Send + 'static,
    ) -> Result<(), DnsServerError> {
        let permit = self.save_lock.clone().lock_owned().await;
        let entries = self.entries.clone();
        #[cfg(test)]
        let seam = self.save_seam.clone();
        let path = path.to_owned();
        // If the join is cancelled, intentional detach: worker owns all resources
        // and serialization; no subsequent save can overtake its publication.
        let job = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let (now, instant) = clock();
            let (snapshot, generation, unchanged, clamped_snapshot) = {
                let mut entries = lock_entries(&entries);
                entries.expire(now, instant);
                // Skip only when wall time covers monotonic elapsed time within the
                // sampling tolerance; otherwise the disk snapshot needs a shorter lease.
                let unchanged = entries.saved.as_ref().is_some_and(
                    |(saved_path, saved_generation, saved_wall, saved_instant)| {
                        saved_path == &path
                            && *saved_generation == entries.generation
                            && saved_clock_covers(*saved_wall, *saved_instant, now, instant)
                    },
                );
                let generation = entries.generation;
                // If wall time rolled back below any retained entry's stamp, the
                // persisted wall ages clamp to zero, so a later wall sample can
                // observe more age than this publication baked into the file:
                // leave `saved` unset so the next save cannot skip on this one.
                let clamped_snapshot = !unchanged
                    && entries
                        .entries
                        .values()
                        .any(|entry| wall_age(entry.resolved_at, now).is_none());
                let snapshot =
                    (!unchanged).then(|| entries.entries.values().cloned().collect::<Vec<_>>());
                (snapshot, generation, unchanged, clamped_snapshot)
            };
            #[cfg(test)]
            {
                let hook = seam.lock().unwrap().take();
                if let Some(SaveSeam { entered, release }) = hook {
                    let _ = entered.send(());
                    release.recv().unwrap();
                }
            }
            if unchanged {
                return Ok(());
            }
            let mut snapshot = snapshot.expect("changed save has snapshot");
            for entry in &mut snapshot {
                let wall = wall_age(entry.resolved_at, now).unwrap_or_default();
                let ttl = entry
                    .ttl
                    .min(entry.remaining(now, instant).saturating_add(wall));
                let delta = entry.ttl.saturating_sub(ttl);
                entry.ttl = ttl;
                // Whole seconds only, as a live read ages a record.
                if delta.as_secs() > 0 {
                    let seconds = u32::try_from(delta.as_secs()).unwrap_or(u32::MAX);
                    entry.packet = age_packet(&entry.packet, seconds)
                        .ok_or_else(|| std::io::Error::other("cache packet aging failed"))?;
                }
            }
            disk::save(&path, &snapshot)?;
            let mut entries = lock_entries(&entries);
            if entries.generation == generation {
                entries.saved = (!clamped_snapshot).then_some((path, generation, now, instant));
            }
            Ok(())
        });
        let result = job.await.map_err(|error| DnsServerError::CacheIo {
            op: "save",
            source: std::io::Error::other(error.to_string()),
        })?;
        result.map_err(|source| DnsServerError::CacheIo { op: "save", source })
    }
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new()
    }
}

fn lock_entries(entries: &Mutex<Entries>) -> MutexGuard<'_, Entries> {
    // Preserve valid entries after an unrelated panic. The map and its owned
    // immutable packets remain memory-safe; expiry/admission enforce their
    // normal bounds on subsequent access. Poison remains diagnostic state.
    entries.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn admit(entries: &mut Entries, key: Query, entry: Entry, now: OffsetDateTime, instant: Instant) {
    entries.expire(now, instant);
    entries.remove(&key);
    while entries.len() >= DNS_CACHE_CAP || entries.payload_bytes + entry.packet.len() > MAX_PAYLOAD
    {
        let Some(victim) = entries.earliest(now, instant).map(|key| key.0.clone()) else {
            break;
        };
        entries.remove(&victim);
    }
    entries.insert(key, entry);
}
