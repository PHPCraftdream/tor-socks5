use super::*;

use crate::persistence::{format_iso, test_parse_count, test_parse_count_reset};

// A distinct bridge line per index: unique address and fingerprint so each
// call creates a new entry.
fn distinct_bridge(i: usize) -> BridgeLine {
    let ip = i + 1;
    let addr = format!(
        "10.{}.{}.{}:443",
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    );
    let fingerprint = format!("{:040X}", i + 1);
    bridge(&format!("obfs4 {addr} {fingerprint} cert=ZZZ iat-mode=0"))
}

#[test]
fn unprobed_flood_is_capped_and_source_offered_survives_eviction() {
    let dir = tmp_dir();
    let path = dir.join("flood.log");
    let now = OffsetDateTime::now_utc();
    let mut store = BridgeStore::load(path.clone()).unwrap();
    let retired = bridge(OBFS4_C);
    store.note_permanent_failure_at(&retired, now);

    // 100 rounds x 200 = 20,000 distinct unprobed bridges: well past the cap.
    for round in 0..100usize {
        for i in 0..200usize {
            store.note_source_at(&distinct_bridge(round * 200 + i), "src", now);
        }
    }
    let offered_before = store
        .source_summary()
        .into_iter()
        .find(|stats| stats.label == "src")
        .expect("src row")
        .offered;
    assert_eq!(offered_before, 20_000);

    store.save().unwrap();
    // The saved file itself must be bounded, not just the reloaded view.
    let saved = std::fs::read_to_string(&path).unwrap();
    let bridge_rows = saved
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count();
    assert!(
        bridge_rows <= MAX_UNPROBED_ENTRIES + 1,
        "saved file has {bridge_rows} bridge rows, exceeding cap plus retired"
    );
    let loaded = BridgeStore::load(path).unwrap();
    let unprobed = loaded.entries.values().filter(|e| e.is_unprobed()).count();
    assert!(
        unprobed <= MAX_UNPROBED_ENTRIES,
        "reloaded unprobed entries {unprobed} exceed cap {MAX_UNPROBED_ENTRIES}"
    );
    assert!(
        loaded.len() <= MAX_UNPROBED_ENTRIES + 1,
        "reloaded len {} exceeds cap plus the retired verdict",
        loaded.len()
    );
    assert!(
        loaded.is_retired(&retired),
        "a retired bridge must survive the unprobed flood"
    );
    let offered_reloaded = loaded
        .source_summary()
        .into_iter()
        .find(|stats| stats.label == "src")
        .expect("src row after reload")
        .offered;
    assert_eq!(
        offered_reloaded, 20_000,
        "offered must survive reload even though unprobed entries were evicted"
    );

    // Lifetime offers stay accurate even after the in-memory entries are
    // evicted: alive/channel_proven/retired come from survivors, offered from
    // the separate counter.
    let mut bounded = store.clone();
    let removed = bounded.enforce_unprobed_limits(now);
    assert!(removed > 0, "enforcement must drop excess unprobed entries");
    assert!(bounded.entries.values().filter(|e| e.is_unprobed()).count() <= MAX_UNPROBED_ENTRIES);
    let offered_after = bounded
        .source_summary()
        .into_iter()
        .find(|stats| stats.label == "src")
        .expect("src row")
        .offered;
    assert_eq!(
        offered_after, 20_000,
        "offered must count all offers even after entries are evicted"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn source_offered_line_round_trips_escaped_labels_and_skips_malformed_tokens() {
    let dir = tmp_dir();
    let path = dir.join("offered.log");
    let now = OffsetDateTime::now_utc();
    let a = distinct_bridge(1);
    let b = distinct_bridge(2);
    let mut store = BridgeStore::load(path.clone()).unwrap();
    store.note_source_at(&a, "feed, one", now);
    store.note_source_at(&b, "feed, one", now);
    store.note_source_at(&a, "colon:label", now);
    store.save().unwrap();

    let loaded = BridgeStore::load(path.clone()).unwrap();
    let summary: BTreeMap<String, usize> = loaded
        .source_summary()
        .into_iter()
        .map(|stats| (stats.label, stats.offered))
        .collect();
    assert_eq!(summary["feed, one"], 2);
    assert_eq!(summary["colon:label"], 1);

    // Malformed tokens are skipped; valid ones still load. Repeated labels
    // keep the last occurrence, so use a distinct label for the injected
    // valid token.
    let raw = std::fs::read_to_string(&path).unwrap();
    let mutated = raw.replace(
        "# srcs-offered=",
        "# srcs-offered=broken,nonum:x,empty:,good:7,feed%20two:9,",
    );
    std::fs::write(&path, mutated).unwrap();
    let parsed = BridgeStore::load(path).unwrap();
    let summary: BTreeMap<String, usize> = parsed
        .source_summary()
        .into_iter()
        .map(|stats| (stats.label, stats.offered))
        .collect();
    assert_eq!(summary["good"], 7);
    assert_eq!(summary["feed two"], 9);
    assert_eq!(summary["feed, one"], 2);
    assert_eq!(summary["colon:label"], 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_unprobed_entries_are_dropped_but_probed_and_retired_survive() {
    let dir = tmp_dir();
    let path = dir.join("age.log");
    let now = OffsetDateTime::now_utc();
    let thirty_one_days = Duration::from_secs(31 * 24 * 3600);
    let old = now - thirty_one_days;
    let unprobed = distinct_bridge(1);
    let probed = distinct_bridge(2);
    let retired = distinct_bridge(3);

    let mut store = BridgeStore::load(path.clone()).unwrap();
    store.note_source_at(&unprobed, "src", old);
    store.record_at(probed.clone(), Duration::from_millis(5), old);
    store.note_permanent_failure_at(&retired, old);
    store.save().unwrap();

    let loaded = BridgeStore::load(path).unwrap();
    assert!(
        loaded.health_snapshot(&unprobed).is_none(),
        "unprobed entry older than UNPROBED_MAX_AGE must be dropped on save"
    );
    assert_eq!(
        loaded.ok_count(&probed),
        1,
        "probed entry of the same age must survive"
    );
    assert!(
        loaded.is_retired(&retired),
        "retired entry of the same age must survive"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn future_timestamps_are_treated_as_elapsed_windows_across_reloads() {
    let dir = tmp_dir();
    let path = dir.join("future.log");
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let future = now + Duration::from_secs(365 * 24 * 3600);
    let a = bridge(OBFS4_A);
    let b = bridge(OBFS4_B);
    let text = format!(
        "# fails=0 seen=0 attempt={f} ok=- latency=0ms chseen=0 chok=- evseen=0 evok=- \
         cfails=0 cobs={f}\n{a}\n\
         # fails=0 seen=1 attempt={f} ok={f} latency=0ms chseen=1 chok=- evseen=0 evok={f} \
         cfails=0 cobs={f}\n{b}\n",
        f = format_iso(future),
        a = OBFS4_A,
        b = OBFS4_B,
    );
    std::fs::write(&path, text).unwrap();

    let mut store = BridgeStore::load_with_now(path.clone(), now).unwrap();
    // Loading must not move the stored timestamps.
    let ea = &store.entries[&key_of(&a)];
    assert_eq!(ea.last_attempt, future);
    assert_eq!(ea.last_circuit_observation, future);
    let eb = &store.entries[&key_of(&b)];
    assert_eq!(eb.last_attempt, future);
    assert_eq!(eb.last_ok, Some(future));
    assert_eq!(eb.last_verified, Some(future));
    assert_eq!(eb.last_circuit_observation, future);
    assert_eq!(
        store.health_snapshot(&a).unwrap().last_circuit_observation,
        Some(future)
    );

    // Real (non-zero) windows: a beyond-tolerance future stamp means the
    // observation time is unknown, so every window counts as elapsed.
    let fail_window = Duration::from_secs(6 * 3600);
    assert!(
        store.note_failure_at(&a, now, fail_window),
        "future attempt must not freeze the failure window"
    );
    assert_eq!(store.fails_of(&a), 1);

    let circuit_window = Duration::from_secs(30 * 60);
    assert!(
        store.note_circuit_failure_at(&a, now, circuit_window),
        "future cobs must not freeze the circuit-failure window"
    );
    assert_eq!(store.circuit_fails(&a), 1);

    let recheck = Duration::from_secs(24 * 3600);
    let due = store.needing_circuit_verification(now, recheck, 10, |_| true);
    assert!(
        due.contains(&b),
        "channel-proven bridge with a future verification must be due"
    );

    // A second load at a later now (no save in between) must still see the
    // stamp unchanged and the bridge still due: loading must not reset age.
    let later = now + Duration::from_secs(3600);
    let reloaded = BridgeStore::load_with_now(path, later).unwrap();
    assert_eq!(
        reloaded.entries[&key_of(&b)].last_verified,
        Some(future),
        "reloading must not move the future verification stamp"
    );
    let due_later = reloaded.needing_circuit_verification(later, recheck, 10, |_| true);
    assert!(
        due_later.contains(&b),
        "recheck must still be due after another load"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failure stamped later the same day than the clock tolerance allows is not
/// "failed today": the bridge is checked again.
#[test]
fn a_future_attempt_of_the_same_day_does_not_count_as_failed_today() {
    let dir = tmp_dir();
    let path = dir.join("same-day.log");
    // 1_800_000_000 is 08:00 UTC, so six hours later is still the same day.
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let a = bridge(OBFS4_A);
    for (offset, failed_today) in [(6 * 3600, false), (60, true)] {
        let stamp = now + Duration::from_secs(offset);
        let text = format!(
            "# fails=1 seen=0 attempt={f} ok=- latency=0ms chseen=0 chok=- evseen=0 evok=- \
             cfails=0 cobs={f}\n{a}\n",
            f = format_iso(stamp),
            a = OBFS4_A,
        );
        std::fs::write(&path, text).unwrap();
        let store = BridgeStore::load_with_now(path.clone(), now).unwrap();
        assert_eq!(store.failed_today(&a, now), failed_today, "offset {offset}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_cached_reuses_unchanged_parse_and_notices_atomic_rewrite() {
    let dir = tmp_dir();
    let path = dir.join("cached.log");
    let a = bridge(OBFS4_A);
    let b = bridge(OBFS4_B);
    let now = OffsetDateTime::now_utc();

    let mut seed = BridgeStore::load(path.clone()).unwrap();
    seed.record_at(a.clone(), Duration::from_millis(10), now);
    seed.save().unwrap();

    test_parse_count_reset();
    let first = BridgeStore::load_cached(path.clone()).unwrap();
    for _ in 0..9 {
        let again = BridgeStore::load_cached(path.clone()).unwrap();
        assert!(
            std::sync::Arc::ptr_eq(&first, &again),
            "unchanged file must return the cached Arc"
        );
    }
    assert_eq!(test_parse_count(), 1, "10 unchanged passes must parse once");
    assert_eq!(first.len(), 1);

    // An independent handle rewrites the file via save's atomic rename, with
    // content of a different length.
    let mut writer = BridgeStore::load(path.clone()).unwrap();
    writer.record_at(b.clone(), Duration::from_millis(20), now);
    writer.save().unwrap();

    let third = BridgeStore::load_cached(path.clone()).unwrap();
    assert_eq!(
        test_parse_count(),
        2,
        "a rewritten file must re-parse exactly once"
    );
    assert_eq!(third.len(), 2, "new content must be visible");
    assert_eq!(third.ok_count(&b), 1);
    assert_eq!(first.len(), 1, "the old snapshot stays immutable");
    assert!(!std::sync::Arc::ptr_eq(&first, &third));
    let _ = std::fs::remove_dir_all(&dir);
}
