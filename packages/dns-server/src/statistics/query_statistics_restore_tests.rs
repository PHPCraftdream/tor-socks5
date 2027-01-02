use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, StatementStatus};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::{
    with_shutdown, FutureHighwater, Health, StatisticsPaths, StatisticsWorker, Store,
    RESTORE_NEXT_PAGE_SQL, SCHEMA,
};

const NOW: i64 = 1_800_000_000;

struct Fixture {
    directory: PathBuf,
    paths: StatisticsPaths,
}

impl Fixture {
    fn new() -> Self {
        static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "dns-statistics-restore-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let paths = StatisticsPaths::from_cache_path(&directory.join("proxy.dns-cache"));
        Self { directory, paths }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Invalid SQLite TEXT bytes in both restore pages must not abort open or refresh.
#[test]
fn restore_discards_invalid_utf8_text_on_every_page_once() {
    let fixture = Fixture::new();
    drop(Store::open(fixture.paths.clone(), NOW).unwrap());
    let database = Connection::open(&fixture.paths.database).unwrap();
    database
        .execute(
            "INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             VALUES(1,CAST(X'80' AS TEXT),1,1,?1,7)",
            [NOW],
        )
        .unwrap();
    database
        .execute(
            "INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             VALUES(2,'first.test.',1,1,?1,101)",
            [NOW],
        )
        .unwrap();
    database
        .execute(
            "WITH RECURSIVE ids(n) AS (SELECT 3 UNION ALL SELECT n+1 FROM ids WHERE n<128)
             INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             SELECT n,printf('f%03d.test.',n),1,1,?1,1 FROM ids",
            [NOW],
        )
        .unwrap();
    database
        .execute(
            "INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             VALUES(129,CAST(X'80' AS TEXT),28,1,?1,9)",
            [NOW],
        )
        .unwrap();
    database
        .execute(
            "INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             VALUES(130,'last.test.',1,1,?1,101)",
            [NOW],
        )
        .unwrap();
    drop(database);

    for (expected_invalid, expected_generation) in [(2, 1), (2, 2)] {
        let mut restored = Store::open(fixture.paths.clone(), NOW).unwrap();
        let health = Health::default();
        let (tx, _rx) = mpsc::channel(1);
        let snapshot = restored
            .refresh(NOW, &tx.downgrade(), &health, false)
            .unwrap()
            .unwrap();
        let totals: (i64, i64, i64) = restored
            .connection
            .query_row(
                "SELECT invalid_restored,
                    (SELECT COUNT(*) FROM query_seconds),
                    (SELECT SUM(count) FROM query_seconds) FROM meta",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(totals, (expected_invalid, 128, 328));
        let metadata: (i64, i64, i64) = restored
            .connection
            .query_row(
                "SELECT highwater,generation,refreshed_at FROM meta",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(metadata, (NOW, expected_generation, NOW));
        let malformed: i64 = restored
            .connection
            .query_row(
                "SELECT COUNT(*) FROM query_seconds
                 WHERE hex(CAST(domain AS BLOB))='80'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(malformed, 0);
        let mut popular_statement = restored
            .connection
            .prepare(
                "SELECT domain,count FROM popular_targets
                 WHERE generation=?1 ORDER BY domain",
            )
            .unwrap();
        let popular = popular_statement
            .query_map([snapshot.generation], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            popular,
            vec![("first.test.".into(), 101), ("last.test.".into(), 101)]
        );
        drop(popular_statement);
        drop(snapshot);
        drop(restored);
    }
}

// SCALE-03: compare the old nullable-cursor scan with the production seek on
// the actual indexed ledger schema, using SQLite VM work rather than timing.
#[test]
fn restore_next_page_keyset_does_not_scale_with_offset() {
    const OLD_PAGING_SQL: &str = "SELECT rowid,domain FROM query_seconds WHERE ?1 IS NULL OR rowid>?1 ORDER BY rowid LIMIT 128";
    const ROW_COUNT: i64 = 4096;
    let database = Connection::open_in_memory().unwrap();
    database.execute_batch(SCHEMA).unwrap();
    database
        .execute(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<?1)
             INSERT INTO query_seconds(rowid,domain,rr_type,class,second,count)
             SELECT n,printf('d%04d.test.',n),1,1,1800000000,1 FROM ids",
            [ROW_COUNT],
        )
        .unwrap();

    let page = |sql: &str, cursor: i64| {
        let mut statement = database.prepare(sql).unwrap();
        let rows = statement
            .query_map([cursor], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        (rows, statement.get_status(StatementStatus::VmStep))
    };
    let measure = |cursor| {
        let (old_page, old_steps) = page(OLD_PAGING_SQL, cursor);
        let (new_page, new_steps) = page(RESTORE_NEXT_PAGE_SQL, cursor);
        assert_eq!(new_page.len(), 128);
        assert_eq!(new_page.first().unwrap().0, cursor + 1);
        assert_eq!(new_page.last().unwrap().0, cursor + 128);
        assert_eq!(new_page, old_page);
        (old_steps, new_steps)
    };
    // Non-null continuation cursors; the late one leaves exactly a full page.
    let (old_early, new_early) = measure(128);
    let (old_late, new_late) = measure(ROW_COUNT - 128);
    let evidence =
        format!("VM steps (early/late): old {old_early}/{old_late}, new {new_early}/{new_late}");
    eprintln!("{evidence}");
    assert!(new_early > 0 && new_late > 0, "{evidence}");
    assert!(new_early < old_early, "{evidence}");
    assert!(old_late >= old_early * 4, "{evidence}");
    assert!(new_late <= new_early + 16, "{evidence}");
    assert!(old_late >= new_late * 4, "{evidence}");
}

/// Future persisted highwater waits on tokio time instead of disabling
/// statistics until restart; catch-up reopens with history intact.
#[tokio::test(start_paused = true)]
async fn future_highwater_retries_when_clock_catches_up() {
    let fixture = Fixture::new();
    drop(Store::open(fixture.paths.clone(), NOW).unwrap());
    let highwater = NOW + 120;
    let database = Connection::open(&fixture.paths.database).unwrap();
    database
        .execute(
            "UPDATE meta SET highwater=?1,accepted=101,saved=101 WHERE id=1",
            [highwater],
        )
        .unwrap();
    database
        .execute(
            "INSERT INTO query_seconds(domain,rr_type,class,second,count)
             VALUES('preserved.test.',1,1,?1,101)",
            [NOW],
        )
        .unwrap();
    drop(database);
    let blocked = match Store::open(fixture.paths.clone(), NOW) {
        Ok(_) => panic!("future highwater must fail loud"),
        Err(error) => {
            error
                .downcast_ref::<FutureHighwater>()
                .expect("typed future highwater error")
                .highwater
        }
    };
    assert_eq!(blocked, highwater);

    let now = Arc::new(AtomicI64::new(NOW));
    let calls = Arc::new(AtomicUsize::new(0));
    let (waiting_tx, mut waiting_rx) = oneshot::channel::<()>();
    let waiting_tx = Mutex::new(Some(waiting_tx));
    let clock_now = now.clone();
    let clock = move || {
        let value = clock_now.load(Ordering::SeqCst);
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            if let Some(tx) = waiting_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
        value
    };
    let paths = fixture.paths.clone();
    let mut open = Box::pin(StatisticsWorker::open_with_clock(paths, clock));
    tokio::select! {
        waiting = &mut waiting_rx => waiting.unwrap(),
        _ = &mut open => panic!("open finished before UTC catch-up"),
    }
    now.store(highwater + 1, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(120)).await;
    let (statistics, worker) = open.await.unwrap();
    assert_eq!(statistics.status().accepted, 101);
    assert_eq!(statistics.status().saved, 101);
    let database = Connection::open(&fixture.paths.database).unwrap();
    let (count, stored): (i64, i64) = database
        .query_row(
            "SELECT (SELECT SUM(count) FROM query_seconds),highwater FROM meta",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((count, stored), (101, highwater + 1));
    drop(database);
    worker.shutdown().await.unwrap();
}

/// Cancelling while waiting for UTC must abort the wait without a timer.
#[tokio::test(start_paused = true)]
async fn future_highwater_wait_aborts_on_shutdown() {
    let fixture = Fixture::new();
    drop(Store::open(fixture.paths.clone(), NOW).unwrap());
    let database = Connection::open(&fixture.paths.database).unwrap();
    database
        .execute("UPDATE meta SET highwater=?1 WHERE id=1", [NOW + 3600])
        .unwrap();
    drop(database);
    let calls = Arc::new(AtomicUsize::new(0));
    let (waiting_tx, mut waiting_rx) = oneshot::channel::<()>();
    let waiting_tx = Mutex::new(Some(waiting_tx));
    let clock = move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            if let Some(tx) = waiting_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        }
        NOW
    };
    let shutdown = CancellationToken::new();
    let paths = fixture.paths.clone();
    let cancel = shutdown.clone();
    let mut open = Box::pin(with_shutdown(cancel, async move {
        StatisticsWorker::open_with_clock(paths, clock).await
    }));
    tokio::select! {
        waiting = &mut waiting_rx => waiting.unwrap(),
        _ = &mut open => panic!("open finished before UTC catch-up"),
    }
    shutdown.cancel();
    let result = tokio::time::timeout(Duration::from_secs(1), open)
        .await
        .expect("shutdown must abort the highwater wait");
    assert!(result.is_err());
}
