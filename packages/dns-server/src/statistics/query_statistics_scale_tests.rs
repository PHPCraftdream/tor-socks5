//! SCALE-04: popularity qualification SQL work on the real bundled SQLite
//! store. What is measured is SQLite VM step counters (Statement::get_status
//! on StatementStatus::VmStep) of the exact production statements below;
//! steps are VM work, never elapsed time or queue drops. The negative control
//! is the previous JOIN-based popularity statement run on identical input.
//! Fixtures are driven through the production Store::batch path: 65,536
//! events equal 16 full queue fills (16 x 4096), drained into 16 full SQL
//! batches per queue (16 x 16 x 256), plus any remainder as one more batch.
//! No clocks, sleeps or network.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::{params, Connection, StatementStatus};

use super::super::{add, Event, Health, StatisticsPaths, BATCH_CAPACITY};
use super::{Store, DOMAIN_SUMMARY_INSERT_SQL, POPULAR_TARGETS_SQL};

const NOW: i64 = 1_800_000_000;

/// Pre-SCALE-04 popularity qualification, kept only as a negative control.
const LEGACY_POPULAR_TARGETS_SQL: &str = "
INSERT INTO popular_targets
SELECT ?1,q.domain,q.rr_type,q.class,SUM(q.count)
FROM query_seconds q JOIN domain_summary d ON d.domain=q.domain
WHERE d.count>100 GROUP BY q.domain,q.rr_type,q.class";

/// Events per ledger row: one event per distinct (domain, second), count 1.
fn ledger_event(domain: &str, second: i64) -> Event {
    Event {
        domain: domain.to_string(),
        second,
        rr_type: 1,
        class: 1,
    }
}

/// Persist events through the production batching path (256 per SQL batch).
fn save_all(store: &mut Store, health: &Health, events: Vec<Event>) {
    for chunk in events.chunks(BATCH_CAPACITY) {
        add(&health.accepted, u64::try_from(chunk.len()).unwrap());
        store.batch(chunk, NOW, health).unwrap();
    }
}

/// Sparse fixture: 1,024 domains. One hot domain with 101 ledger rows
/// (count 101, qualifies), 1,023 cold domains with 64 rows each (count 64,
/// does not qualify). 65,573 rows = 16 full queue fills (65,536) + 37.
fn sparse_events() -> Vec<Event> {
    let mut events = Vec::new();
    for index in 0..101 {
        events.push(ledger_event("hot.test.", NOW - 2000 + index));
    }
    for domain in 0..1023 {
        let name = format!("cold{domain:04}.test.");
        for index in 0..64 {
            events.push(ledger_event(&name, NOW - 1000 + index));
        }
    }
    events
}

/// Dense fixture: 256 domains x 256 seconds = exactly 65,536 rows
/// (16 full queue fills, 256 full SQL batches); every domain qualifies.
fn dense_events() -> Vec<Event> {
    let mut events = Vec::new();
    for domain in 0..256 {
        let name = format!("warm{domain:03}.test.");
        for index in 0..256 {
            events.push(ledger_event(&name, NOW - 1000 + index));
        }
    }
    events
}

struct ScaleFixture {
    directory: PathBuf,
}

impl ScaleFixture {
    fn open(&self) -> Store {
        Store::open(
            StatisticsPaths::from_cache_path(&self.directory.join("proxy.dns-cache")),
            NOW,
        )
        .unwrap()
    }
}

impl Drop for ScaleFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn fixture(tag: &str) -> ScaleFixture {
    static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let directory = std::env::temp_dir().join(format!(
        "dns-statistics-scale-{tag}-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir(&directory).unwrap();
    ScaleFixture { directory }
}

/// One transaction: rebuild domain_summary with production SQL, then run
/// each popularity statement and capture (rows, VM steps) independently.
fn measure(store: &mut Store, generation: i64) -> (Measurement, Measurement, i32) {
    let tx = store.connection.transaction().unwrap();
    tx.execute("DELETE FROM popular_targets", []).unwrap();
    tx.execute("DELETE FROM domain_summary", []).unwrap();
    let mut summary = tx.prepare(DOMAIN_SUMMARY_INSERT_SQL).unwrap();
    summary.execute(params![NOW]).unwrap();
    let summary_steps = summary.get_status(StatementStatus::VmStep);
    drop(summary);
    let candidate = qualify(&tx, POPULAR_TARGETS_SQL, generation);
    tx.execute("DELETE FROM popular_targets", []).unwrap();
    let legacy = qualify(&tx, LEGACY_POPULAR_TARGETS_SQL, generation);
    tx.rollback().unwrap();
    (candidate, legacy, summary_steps)
}

type Row = (String, u16, u16, i64);
type Measurement = (Vec<Row>, i32);

fn qualify(tx: &Connection, sql: &str, generation: i64) -> (Vec<Row>, i32) {
    let mut statement = tx.prepare(sql).unwrap();
    let inserted = statement.execute(params![generation]).unwrap();
    let steps = statement.get_status(StatementStatus::VmStep);
    drop(statement);
    let rows = tx
        .prepare(
            "SELECT domain,rr_type,class,count FROM popular_targets
            WHERE generation=?1 ORDER BY domain,rr_type,class",
        )
        .unwrap()
        .query_map(params![generation], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u16>(1)?,
                row.get::<_, u16>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(rows.len(), inserted);
    (rows, steps)
}

fn assert_candidate_beats_legacy(
    candidate: &Measurement,
    legacy: &Measurement,
    summary_steps: i32,
    context: &str,
) {
    let (candidate_rows, candidate_steps) = candidate;
    let (legacy_rows, legacy_steps) = legacy;
    let evidence = format!(
        "{context}: VM steps summary={summary_steps} candidate={candidate_steps} legacy={legacy_steps}"
    );
    eprintln!("{evidence}");
    // Correctness on identical input: candidate output equals legacy output.
    assert_eq!(candidate_rows, legacy_rows, "{evidence}");
    // Cost guard, not a version-fragile budget: fails if production reverts
    // to the legacy JOIN statement. Both measured statements stay positive;
    // dense input is near the bundled ~23% step reduction, so a strict
    // improvement is the only portable relative bound.
    assert!(*candidate_steps > 0 && *legacy_steps > 0, "{evidence}");
    assert!(candidate_steps < legacy_steps, "{evidence}");
    assert!(summary_steps > 0, "{evidence}");
}

/// Sparse ledger: one qualifying domain among 1,024 on 65,573 rows.
#[test]
fn sparse_popularity_qualification_probes_instead_of_joining() {
    let fixture = fixture("sparse");
    let mut store = fixture.open();
    let health = Health::default();
    let events = sparse_events();
    assert_eq!(events.len(), 65_573);
    save_all(&mut store, &health, events);
    let (candidate, legacy, summary_steps) = measure(&mut store, 1);
    // Exactly the hot domain, one aggregated row per (rr_type, class).
    assert_eq!(candidate.0, vec![("hot.test.".to_string(), 1, 1, 101)]);
    assert_candidate_beats_legacy(&candidate, &legacy, summary_steps, "sparse");
}

/// Dense ledger: all 256 domains qualify on exactly 65,536 rows.
#[test]
fn dense_popularity_qualification_all_domains_qualify() {
    let fixture = fixture("dense");
    let mut store = fixture.open();
    let health = Health::default();
    let events = dense_events();
    assert_eq!(events.len(), 65_536);
    save_all(&mut store, &health, events);
    let (candidate, legacy, summary_steps) = measure(&mut store, 1);
    // All 256 domains qualify, one aggregated row each.
    assert_eq!(candidate.0.len(), 256);
    assert!(candidate
        .0
        .iter()
        .all(|(domain, _, _, count)| domain.ends_with(".test.") && *count == 256));
    assert_candidate_beats_legacy(&candidate, &legacy, summary_steps, "dense");
}
