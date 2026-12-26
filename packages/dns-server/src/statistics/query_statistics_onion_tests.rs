use super::*;

#[test]
fn historical_onion_names_stay_in_history_but_not_popularity() {
    let fixture = Fixture::new();
    let health = Health::default();
    let mut store = fixture.store();
    for name in ["OnIoN", "a.b.ONION.", "notonion", "onion.test"] {
        let query = question(name, RecordType::A, DNSClass::IN);
        save(&mut store, &health, &query, 101, NOW, NOW);
    }
    drop(store);
    let mut store = fixture.store();
    let snapshot = refresh(&mut store, NOW, &health);
    assert_eq!(
        tuple_rows(&store, snapshot.generation),
        vec![
            ("notonion.".into(), 1, 1, 101),
            ("onion.test.".into(), 1, 1, 101)
        ]
    );
    let text = fs::read_to_string(&fixture.paths.snapshot).unwrap();
    let names: Vec<_> = text
        .lines()
        .skip(1)
        .map(|line| line.split('\t').next().unwrap())
        .collect();
    assert_eq!(names, ["notonion.", "onion.test."]);
    let retained: i64 = store
        .connection
        .query_row(
            "SELECT SUM(count) FROM query_seconds WHERE domain IN ('onion.', 'a.b.onion.')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained, 202);
}

/// Counterfactual: "foo\.onion." ends in ".onion." textually, but its final
/// parsed label is the single label "foo.onion", so a GLOB would wrongly
/// exclude it. Exclusion must be the parsed label, applied before SUM — a
/// wrongly-summed excluded i64::MAX row overflows the aggregate. Rows reload
/// through the restored path, not the live receipt path.
#[test]
fn escaped_dot_label_is_not_onion_and_restored_onion_rows_stay_excluded() {
    let fixture = Fixture::new();
    let health = Health::default();
    {
        let mut store = fixture.store();
        // "foo\.onion" is the single label "foo.onion" plus root; keep it.
        let kept = question("foo\\.onion", RecordType::A, DNSClass::IN);
        let excluded = question("a.b.onion.", RecordType::A, DNSClass::IN);
        save(&mut store, &health, &kept, 150, NOW, NOW);
        save(&mut store, &health, &excluded, 150, NOW, NOW);
        drop(store);
    }
    let mut store = fixture.store();
    // Parsed-shape oracle: escaped dot stays inside one label.
    assert_eq!(
        Name::from_ascii("foo\\.onion.").unwrap().iter().next_back(),
        Some(&b"foo.onion"[..])
    );
    // Direct restore-valid stored row (distinct second avoids the event PK):
    // refresh must exclude it before SUM, or grouping it with any included
    // count overflows and fails.
    store
        .connection
        .execute(
            "INSERT INTO query_seconds(domain,rr_type,class,second,count)
            VALUES('a.b.onion.',1,1,?1,9223372036854775807)",
            [NOW - 1],
        )
        .unwrap();
    let snapshot = refresh(&mut store, NOW, &health);
    assert_eq!(
        tuple_rows(&store, snapshot.generation),
        vec![("foo\\.onion.".into(), 1, 1, 150)]
    );
    let text = fs::read_to_string(&fixture.paths.snapshot).unwrap();
    assert_eq!(
        text,
        "domain\tcount\trefreshed_at\nfoo\\.onion.\t150\t2027-01-15T08:00:00Z\n"
    );
    // Both domains remain in the second-level history ledger.
    let kept: i64 = store
        .connection
        .query_row(
            "SELECT SUM(count) FROM query_seconds WHERE domain='foo\\.onion.'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 150);
    let excluded_rows: i64 = store
        .connection
        .query_row(
            "SELECT COUNT(*) FROM query_seconds WHERE domain='a.b.onion.'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(excluded_rows, 2);
    // Onion history stays out of the derived summary even though its rows
    // remain in the ledger.
    let summaries: i64 = store
        .connection
        .query_row("SELECT COUNT(*) FROM domain_summary", [], |row| row.get(0))
        .unwrap();
    assert_eq!(summaries, 1);
}
