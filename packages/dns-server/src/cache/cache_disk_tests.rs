use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        // create_dir (not create_dir_all) never reuses/deletes another test's dir.
        loop {
            let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("dns-packet-tests-{}-{seq}", std::process::id()));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("scratch directory: {error}"),
            }
        }
    }
    fn file(&self) -> PathBuf {
        self.0.join("cache.bin")
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn snapshot(cache: &DnsCache) -> Vec<Entry> {
    lock_entries(&cache.entries).values().cloned().collect()
}

#[test]
fn disk_writer_batches_small_fields_without_changing_v1_bytes() {
    let cache = DnsCache::new();
    cache.insert_at(&q(), &answer(&q(), 60), epoch(), Instant::now());
    let entries = snapshot(&cache);
    let mut bytes = Vec::new();
    let mut writes = 0;
    disk::write_snapshot(
        |chunk| {
            writes += 1;
            bytes.extend_from_slice(chunk);
            Ok(())
        },
        &entries,
    )
    .unwrap();
    assert_eq!(bytes, disk::encode_fixture(&entries));
    assert_eq!(writes, 1);
}

#[tokio::test]
async fn unchanged_save_skips_publish_and_changed_entry_saves_other_path() {
    let scratch = Scratch::new();
    let cache = DnsCache::new();
    let now = epoch();
    let instant = Instant::now();
    let mut original = answer(&q(), 60);
    original.resolved_at = now;
    cache.insert_at(&q(), &original, now, instant);
    let path = scratch.file();
    cache
        .save_with_clock(&path, move || (now, instant))
        .await
        .unwrap();

    // Overwrite the published file with a marker: an unchanged save must skip
    // publication and leave the marker in place.
    std::fs::write(&path, b"marker").unwrap();
    cache
        .save_with_clock(&path, move || (now, instant))
        .await
        .unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"marker");

    let mut replacement = answer(&q(), 60);
    replacement.resolved_at = now;
    replacement.message.answers[0].data = RData::A(A::new(4, 3, 2, 1));
    cache.insert_at(&q(), &replacement, now, instant);
    for target in [path, scratch.0.join("other.bin")] {
        cache
            .save_with_clock(&target, move || (now, instant))
            .await
            .unwrap();
        assert_eq!(
            DnsCache::from_entries(disk::load(&target, now, instant))
                .get_at(&q(), now, instant)
                .unwrap()
                .message
                .answers[0]
                .data,
            RData::A(A::new(4, 3, 2, 1))
        );
    }
}

#[tokio::test]
async fn failed_save_is_retried_without_losing_entries() {
    let scratch = Scratch::new();
    let cache = DnsCache::new();
    let now = OffsetDateTime::now_utc();
    let mut fresh = answer(&q(), 60);
    fresh.resolved_at = now;
    cache.insert_at(&q(), &fresh, now, Instant::now());
    let path = scratch.0.join("cache.bin");
    std::fs::create_dir(&path).unwrap();
    assert!(cache.save(&path).await.is_err());
    assert_eq!(cache.len(), 1);
    std::fs::remove_dir(&path).unwrap();
    cache.save(&path).await.unwrap();
    assert_eq!(
        disk::load(&path, OffsetDateTime::now_utc(), Instant::now()).len(),
        1
    );
}

#[test]
fn unchanged_save_clock_gate_tolerates_sampling_noise_but_rejects_rollback() {
    let wall = epoch();
    let instant = Instant::now();
    assert!(saved_clock_covers(
        wall,
        instant,
        wall + time::Duration::milliseconds(1),
        instant + Duration::from_millis(2),
    ));
    assert!(!saved_clock_covers(
        wall,
        instant,
        wall - time::Duration::milliseconds(2),
        instant + Duration::from_millis(2),
    ));
}

#[test]
fn restore_replaces_duplicate_deadlines_and_rejects_onion_frames() {
    let start = Instant::now();
    let cache = DnsCache::new();
    let onion = query("hidden.OnIoN.", RecordType::A, DNSClass::IN);
    cache.insert_at(&onion, &answer(&onion, 60), epoch(), start);
    assert!(cache.is_empty());
    cache.insert_at(&q(), &answer(&q(), 60), epoch(), start);
    let original = snapshot(&cache).pop().unwrap();
    let mut blocked = original.clone();
    blocked.packet = answer(&onion, 60).message.to_vec().unwrap().into();
    let mut replacement = original.clone();
    replacement.ttl = Duration::from_secs(20);
    let data = disk::encode_fixture(&[original, blocked, replacement]);
    let now = epoch() + time::Duration::seconds(5);
    let mut restored = disk::decode(&data, now, start);
    assert_eq!(restored.len(), 1);
    assert_indexes(&restored);
    assert_eq!(
        restored.entries[&q()].remaining(now, start),
        Duration::from_secs(15)
    );
    restored.expire(epoch(), start + Duration::from_secs(15));
    assert!(restored.is_empty());
    assert_indexes(&restored);
}

#[test]
fn disk_roundtrip_preserves_packets_nanos_type_class_case_and_expiry() {
    let scratch = Scratch::new();
    let cache = DnsCache::new();
    let instant = Instant::now();
    let mut original = answer(&q(), 90);
    original.resolved_at = epoch().replace_nanosecond(123_456_789).unwrap();
    let now = original.resolved_at;
    cache.insert_at(&q(), &original, now, instant);
    let other = query("WWW.EXAMPLE.", RecordType::A, DNSClass::CH);
    cache.insert_at(&other, &answer(&other, 60), now, instant);
    disk::save(&scratch.file(), &snapshot(&cache)).unwrap();
    let loaded = DnsCache::from_entries(disk::load(&scratch.file(), now, instant));
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded.get_at(&q(), now, instant).unwrap(), original);
    assert!(loaded.get_at(&other, now, instant).is_some());
    assert!(loaded
        .get_at(
            &query("www.example.", RecordType::AAAA, DNSClass::IN),
            now,
            instant
        )
        .is_none());
    let end = now + time::Duration::seconds(90);
    assert!(DnsCache::from_entries(disk::load(&scratch.file(), end, instant)).is_empty());
}

#[test]
fn disk_restore_relative_admission_accepts_relative_and_absolute_case_variants() {
    let scratch = Scratch::new();
    let relative = query("WWW.Example", RecordType::A, DNSClass::IN);
    let cache = DnsCache::new();
    let instant = Instant::now();
    cache.insert_at(&relative, &answer(&q(), 60), epoch(), instant);
    disk::save(&scratch.file(), &snapshot(&cache)).unwrap();
    let loaded = DnsCache::from_entries(disk::load(&scratch.file(), epoch(), instant));
    assert_eq!(loaded.len(), 1);
    assert!(loaded.get_at(&relative, epoch(), instant).is_some());
    assert!(loaded.get_at(&q(), epoch(), instant).is_some());
    let end = epoch() + time::Duration::seconds(60);
    assert!(loaded.get_at(&relative, end, instant).is_none());
    assert!(loaded.is_empty());
}

#[test]
fn disk_save_load_save_never_restamps_or_rejuvenates() {
    let scratch = Scratch::new();
    let cache = DnsCache::new();
    let instant = Instant::now();
    cache.insert_at(&q(), &answer(&q(), 60), epoch(), instant);
    disk::save(&scratch.file(), &snapshot(&cache)).unwrap();
    let later = epoch() + time::Duration::seconds(40);
    let loaded = DnsCache::from_entries(disk::load(&scratch.file(), later, instant));
    assert_eq!(
        loaded.get_at(&q(), later, instant).unwrap().ttl,
        Duration::from_secs(20)
    );
    disk::save(&scratch.file(), &snapshot(&loaded)).unwrap();
    let end = epoch() + time::Duration::seconds(60);
    assert!(disk::load(&scratch.file(), end, instant).is_empty());
}

#[test]
fn disk_negative_roundtrip_retains_soa_rcode_and_decrements_negative_ttl() {
    let scratch = Scratch::new();
    let instant = Instant::now();
    for rcode in [ResponseCode::NoError, ResponseCode::NXDomain] {
        let cache = DnsCache::new();
        cache.insert_at(&q(), &negative(&q(), rcode, 120, 45), epoch(), instant);
        disk::save(&scratch.file(), &snapshot(&cache)).unwrap();
        let later = epoch() + time::Duration::seconds(10);
        let loaded = DnsCache::from_entries(disk::load(&scratch.file(), later, instant));
        let hit = loaded.get_at(&q(), later, instant).unwrap();
        assert_eq!(hit.message.metadata.response_code, rcode);
        assert_eq!(hit.message.authorities[0].ttl, 35);
        assert_eq!(hit.ttl, Duration::from_secs(35));
    }
}

#[test]
fn disk_corruption_old_rows_versions_and_noncacheable_packets_fail_closed() {
    let instant = Instant::now();
    let cache = DnsCache::new();
    cache.insert_at(&q(), &answer(&q(), 60), epoch(), instant);
    let good = disk::encode_fixture(&snapshot(&cache));
    for length in 0..good.len() {
        assert!(disk::decode(&good[..length], epoch(), instant).is_empty());
    }
    assert!(disk::decode(b"www.example\t1.2.3.4\t60\t1700000000\n", epoch(), instant).is_empty());
    let mut wrong_version = good.clone();
    wrong_version[16] = 2;
    assert!(disk::decode(&wrong_version, epoch(), instant).is_empty());
    let mut invalid_frame = snapshot(&cache)[0].clone();
    invalid_frame.packet = Arc::from([0_u8; 12]);
    let mut frames = vec![invalid_frame];
    frames.extend(snapshot(&cache));
    assert_eq!(
        disk::decode(&disk::encode_fixture(&frames), epoch(), instant).len(),
        1
    );
    let mut failure = answer(&q(), 60);
    failure.message.metadata.response_code = ResponseCode::ServFail;
    frames[0].packet = failure.message.to_vec().unwrap().into();
    assert_eq!(
        disk::decode(&disk::encode_fixture(&frames), epoch(), instant).len(),
        1
    );
}

#[test]
fn disk_cap_and_payload_budget_bound_restored_state() {
    let instant = Instant::now();
    let cache = DnsCache::new();
    cache.insert_at(&q(), &answer(&q(), 600), epoch(), instant);
    let template = snapshot(&cache)[0].clone();
    let mut frames = Vec::new();
    for index in 0..DNS_CACHE_CAP + 1 {
        let query = query(
            &format!("host-{index}.example."),
            RecordType::A,
            DNSClass::IN,
        );
        let mut entry = template.clone();
        entry.packet = answer(&query, 600).message.to_vec().unwrap().into();
        frames.push(entry);
    }
    let restored = disk::decode(&disk::encode_fixture(&frames), epoch(), instant);
    assert_indexes(&restored);
    assert_eq!(restored.len(), DNS_CACHE_CAP);
    // Exercise aggregate admission directly with maximally sized retained packets.
    let mut entries = Entries::default();
    for index in 0..300 {
        let query = query(
            &format!("large-{index}.example."),
            RecordType::A,
            DNSClass::IN,
        );
        let mut entry = template.clone();
        entry.packet = vec![0; MAX_PACKET].into();
        admit(
            &mut entries,
            admitted_query(&query),
            entry,
            epoch(),
            instant,
        );
    }
    assert_indexes(&entries);
    assert!(entries.payload_bytes <= MAX_PAYLOAD);
    assert!(entries.len() < 300);
    assert!(disk::decode(
        &vec![0; MAX_PAYLOAD + DNS_CACHE_CAP * 32 + 17],
        epoch(),
        instant
    )
    .is_empty());
}

#[tokio::test]
async fn save_with_clock_ages_packet_for_short_imposed_lease() {
    let scratch = Scratch::new();
    let resolved_at = epoch();
    let start = Instant::now();
    let query = query("www.example.", RecordType::TXT, DNSClass::IN);

    let after_ten = resolved_at + time::Duration::seconds(10);
    // Saved wall time, sampling noise, persisted lease, remaining lease.
    let cases = [
        (after_ten, 0, 20_000_000, 10_000_000),
        (resolved_at, 0, 10_000_000, 10_000_000),
        (after_ten, 500, 19_999_500, 9_999_500),
    ];
    for (index, (saved_wall, noise, lease, left)) in cases.into_iter().enumerate() {
        let mut original = negative(&query, ResponseCode::NXDomain, 120, 45);
        normalize_negative_soa_ttl(&query, &mut original.message);
        original.ttl = Duration::from_secs(20);
        original.resolved_at = resolved_at;
        let cache = DnsCache::new();
        cache.insert_at(&query, &original, resolved_at, start);

        let saved_instant = start + Duration::from_secs(10) + Duration::from_micros(noise);
        let path = scratch.0.join(format!("clock-case-{index}.bin"));
        cache
            .save_with_clock(&path, move || (saved_wall, saved_instant))
            .await
            .unwrap();

        assert_eq!(
            cache
                .get_at(&query, resolved_at, start)
                .unwrap()
                .message
                .authorities[0]
                .ttl,
            45
        );
        let persisted = disk::load(&path, saved_wall, saved_instant);
        assert_eq!(persisted.entries[&query].ttl, Duration::from_micros(lease));
        let restored = DnsCache::from_entries(persisted);
        let hit = restored.get_at(&query, saved_wall, saved_instant).unwrap();
        assert_eq!(hit.ttl, Duration::from_micros(left));
        assert_eq!(hit.message.authorities[0].ttl, 35);
        assert!(restored
            .get_at(&query, saved_wall, start + Duration::from_secs(20))
            .is_none());
    }
}

#[tokio::test]
async fn save_after_clamped_wall_age_republishes_instead_of_skipping() {
    let scratch = Scratch::new();
    let resolved_at = epoch();
    let start = Instant::now();
    let path = scratch.file();

    let cache = DnsCache::new();
    let mut mixed = answer(&q(), 60);
    mixed.resolved_at = resolved_at;
    mixed.message.authorities.push(Record::from_rdata(
        Name::from_ascii("example.").unwrap(),
        90,
        RData::TXT(TXT::new(vec!["authority".into()])),
    ));
    mixed.message.additionals.push(Record::from_rdata(
        Name::from_ascii("ns.example.").unwrap(),
        120,
        RData::A(A::new(5, 6, 7, 8)),
    ));
    mixed.message.edns = Some(hickory_proto::op::Edns::new());
    cache.insert_at(&q(), &mixed, resolved_at, start);
    cache
        .save_with_clock(&path, move || {
            (
                resolved_at - time::Duration::seconds(20),
                start + Duration::from_secs(10),
            )
        })
        .await
        .unwrap();
    assert_eq!(
        disk::load(&path, resolved_at, start).entries[&q()].ttl,
        Duration::from_secs(50)
    );
    cache
        .save_with_clock(&path, move || {
            (resolved_at, start + Duration::from_secs(30))
        })
        .await
        .unwrap();
    assert_eq!(
        disk::load(&path, resolved_at, start).entries[&q()].ttl,
        Duration::from_secs(30)
    );

    let restored_at = start + Duration::from_secs(30);
    let restored = DnsCache::from_entries(disk::load(&path, resolved_at, restored_at));
    let first = restored.get_at(&q(), resolved_at, restored_at).unwrap();
    assert_eq!(first.ttl, Duration::from_secs(30));
    assert_eq!(first.message.answers[0].ttl, 30);
    let mut request = Message::new(
        17,
        hickory_proto::op::MessageType::Query,
        hickory_proto::op::OpCode::Query,
    );
    request.queries.push(q());
    let bytes = crate::server::encode_cached_for_test(&request, first.message.clone()).unwrap();
    let encoded = Message::from_vec(&bytes).unwrap();
    assert_eq!(encoded.answers[0].ttl, 30);
    assert_eq!(first.message.authorities[0].ttl, 60);
    assert_eq!(first.message.additionals[0].ttl, 90);
    let expected_edns = Message::from_vec(&mixed.message.to_vec().unwrap())
        .unwrap()
        .edns;
    assert_eq!(first.message.edns, expected_edns);

    let next_wall = resolved_at + time::Duration::seconds(5);
    let next_instant = restored_at + Duration::from_secs(5);
    restored
        .save_with_clock(&path, move || (next_wall, next_instant))
        .await
        .unwrap();
    let second = DnsCache::from_entries(disk::load(&path, next_wall, next_instant));
    let second_hit = second.get_at(&q(), next_wall, next_instant).unwrap();
    assert_eq!(second_hit.ttl, Duration::from_secs(25));
    let bytes =
        crate::server::encode_cached_for_test(&request, second_hit.message.clone()).unwrap();
    let encoded = Message::from_vec(&bytes).unwrap();
    assert_eq!(encoded.answers[0].ttl, 25);
    assert_eq!(second_hit.message.authorities[0].ttl, 55);
    assert_eq!(second_hit.message.additionals[0].ttl, 85);
    let wall_expiry = resolved_at + time::Duration::seconds(30);
    assert!(second.get_at(&q(), wall_expiry, next_instant).is_none());

    let negative_path = scratch.0.join("negative.bin");
    let negative_cache = DnsCache::new();
    let negative_query = query("www.example.", RecordType::TXT, DNSClass::IN);
    let mut negative = negative(&negative_query, ResponseCode::NXDomain, 120, 45);
    negative.resolved_at = resolved_at;
    negative_cache.insert_at(&negative_query, &negative, resolved_at, start);
    negative_cache
        .save_with_clock(&negative_path, move || {
            (resolved_at, start + Duration::from_secs(15))
        })
        .await
        .unwrap();
    let negative_at = start + Duration::from_secs(15);
    let negative_restored =
        DnsCache::from_entries(disk::load(&negative_path, resolved_at, negative_at));
    let negative_hit = negative_restored
        .get_at(&negative_query, resolved_at, negative_at)
        .unwrap();
    let mut negative_request = Message::new(
        17,
        hickory_proto::op::MessageType::Query,
        hickory_proto::op::OpCode::Query,
    );
    negative_request.queries.push(negative_query.clone());
    let bytes =
        crate::server::encode_cached_for_test(&negative_request, negative_hit.message.clone())
            .unwrap();
    let encoded = Message::from_vec(&bytes).unwrap();
    assert_eq!(encoded.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(encoded.authorities[0].ttl, 30);
    assert_eq!(negative_hit.ttl, Duration::from_secs(30));
    assert_eq!(negative_hit.message.authorities[0].ttl, 30);

    let negative_next_wall = resolved_at + time::Duration::seconds(5);
    let negative_next_instant = negative_at + Duration::from_secs(5);
    negative_restored
        .save_with_clock(&negative_path, move || {
            (negative_next_wall, negative_next_instant)
        })
        .await
        .unwrap();
    let negative_second = DnsCache::from_entries(disk::load(
        &negative_path,
        negative_next_wall,
        negative_next_instant,
    ));
    let negative_second_hit = negative_second
        .get_at(&negative_query, negative_next_wall, negative_next_instant)
        .unwrap();
    assert_eq!(negative_second_hit.ttl, Duration::from_secs(25));
    let negative_second_bytes = crate::server::encode_cached_for_test(
        &negative_request,
        negative_second_hit.message.clone(),
    )
    .unwrap();
    let negative_second_encoded = Message::from_vec(&negative_second_bytes).unwrap();
    assert_eq!(negative_second_encoded.authorities[0].ttl, 25);
    assert!(negative_second
        .get_at(
            &negative_query,
            negative_next_wall,
            start + Duration::from_secs(45)
        )
        .is_none());
}

#[tokio::test]
async fn cancelled_save_retains_serialization_until_worker_finishes() {
    let scratch = Scratch::new();
    let cache = Arc::new(DnsCache::new());
    let now = OffsetDateTime::now_utc();
    let mut original = answer(&q(), 600);
    original.resolved_at = now;
    cache.insert(&q(), &original);
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    *cache.save_seam.lock().unwrap() = Some(SaveSeam {
        entered: entered_tx,
        release: release_rx,
    });
    let first_cache = cache.clone();
    let first_path = scratch.file();
    let first = tokio::spawn(async move { first_cache.save(&first_path).await });
    entered_rx.await.unwrap();
    first.abort();
    let cancelled = first.await.unwrap_err().is_cancelled();
    let worker_holds_gate = cache.save_lock.try_lock().is_err();
    let mut replacement = answer(&q(), 600);
    replacement.resolved_at = OffsetDateTime::now_utc();
    replacement.message.answers[0].data = RData::A(A::new(9, 8, 7, 6));
    cache.insert(&q(), &replacement);
    release_tx.send(()).unwrap();
    assert!(cancelled);
    assert!(
        worker_holds_gate,
        "cancelled caller must not release worker's gate"
    );
    cache.save(&scratch.file()).await.unwrap();
    let loaded = DnsCache::load(&scratch.file()).await;
    assert_eq!(
        loaded.get(&q()).unwrap().message.answers[0].data,
        RData::A(A::new(9, 8, 7, 6))
    );
}
