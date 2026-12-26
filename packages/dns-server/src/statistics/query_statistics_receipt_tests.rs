//! Receipt trust-boundary regressions using real collector admission and SQLite.
use super::*;

#[tokio::test(start_paused = true)]
async fn partial_batch_flushes_at_first_event_deadline() {
    let fixture = Fixture::new();
    let health = Arc::new(Health::default());
    let (tx, rx) = mpsc::channel::<Command>(16);
    let (done, finished) = oneshot::channel();
    let worker = store::serve(
        fixture.store(),
        rx,
        tx.downgrade(),
        health.clone(),
        || NOW,
        done,
    );
    tokio::pin!(worker);
    let tx = QueryStatistics { tx, health };
    let query = question("delay.test", RecordType::A, DNSClass::IN);
    for _ in 0..3 {
        assert_eq!(tx.record_at(&query, NOW), RecordOutcome::Accepted);
    }
    assert_eq!(tx.status().accepted, 3);

    // Poll once to drain ingress and arm the timer without advancing time.
    tokio::select! {
        biased;
        () = &mut worker => panic!("collector exited before deadline"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(tx.status().saved, 0);
    tokio::time::advance(BATCH_DELAY + Duration::from_millis(1)).await;
    tokio::select! {
        biased;
        () = &mut worker => panic!("collector exited before shutdown"),
        () = std::future::ready(()) => {}
    }
    assert_eq!(tx.status().saved, 3);
    drop(tx);
    worker.await;
    finished.await.unwrap().unwrap();
}

/// Red if receipt<=collector-now is restored: ledger/popularity lose all 101.
#[test]
fn trusted_receipts_survive_collector_rollback_even_in_first_batch() {
    for initial in [NOW, NOW - 20] {
        let fixture = Fixture::new();
        let mut store = store::Store::open(fixture.paths.clone(), initial).unwrap();
        let health = Health::default();
        let query = question("receipt.test", RecordType::A, DNSClass::IN);
        save(&mut store, &health, &query, 101, NOW, NOW - 10);
        let ledger: (i64, i64, i64) = store
            .connection
            .query_row(
                "SELECT MIN(second),MAX(second),SUM(count) FROM query_seconds",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            ledger,
            (NOW, NOW, 101),
            "trusted 101 receipts must actually reach ledger"
        );
        let snapshot = refresh(&mut store, NOW - 10, &health);
        assert_eq!(
            tuple_rows(&store, snapshot.generation),
            vec![("receipt.test.".into(), 1, 1, 101)]
        );
        let status = health.status();
        assert_eq!(
            (
                status.accepted,
                status.saved,
                status.expired,
                status.unsaved,
                status.pending
            ),
            (101, 101, 0, 0, 0)
        );
        assert_eq!(
            status.accepted,
            status.saved + status.expired + status.unsaved + status.pending
        );
    }
}

/// Admission begins only after restore/ready, just like the production API.
/// The first batch clock blocks only the dedicated collector thread. Bounded
/// synchronous release and async acknowledgement make this instance-local gate
/// deterministic without blocking a runtime worker or changing core accounting.
#[tokio::test]
async fn collector_persists_101_pre_rollback_receipts_and_qualifies_them() {
    for initial in [NOW, NOW - 20] {
        let fixture = Fixture::new();
        let health = Arc::new(Health::default());
        let (tx, rx) = mpsc::channel(INGRESS_CAPACITY);
        let statistics = QueryStatistics {
            tx: tx.clone(),
            health: health.clone(),
        };
        let query = question("collector-receipt.test", RecordType::A, DNSClass::IN);
        let (ready, started) = oneshot::channel();
        let (done, finished) = oneshot::channel();
        let (at_batch, batch_clock_entered) = oneshot::channel();
        let (release, released) = std::sync::mpsc::sync_channel(1);
        let paths = fixture.paths.clone();
        let thread_health = health.clone();
        let weak = tx.downgrade();
        let thread = std::thread::spawn(move || {
            let mut first = true;
            let mut at_batch = Some(at_batch);
            store::run_with_clock(paths, rx, weak, thread_health, ready, done, move || {
                if first {
                    first = false;
                    initial
                } else {
                    if let Some(at_batch) = at_batch.take() {
                        // The test awaits this signal; no coalescing/global gate.
                        at_batch.send(()).unwrap();
                        released.recv().unwrap();
                    }
                    NOW - 10
                }
            });
        });
        let worker = StatisticsWorker {
            tx,
            health,
            owner: {
                let mut owner = Reservation::claim(fixture.paths.database.clone()).unwrap();
                owner.pending = Some(Pending::Running(finished, thread));
                owner
            },
        };
        started.await.unwrap().unwrap();
        assert_eq!(statistics.status().accepted, 0);
        // First real admission wakes blocking_recv and reaches the clock gate.
        assert_eq!(statistics.record_at(&query, NOW), RecordOutcome::Accepted);
        batch_clock_entered.await.unwrap();
        for _ in 1..101 {
            assert_eq!(statistics.record_at(&query, NOW), RecordOutcome::Accepted);
        }
        let queued = statistics.status();
        assert_eq!(
            (queued.accepted, queued.saved, queued.pending),
            (101, 0, 101)
        );
        let (reply, snapshot) = oneshot::channel();
        statistics
            .tx
            .try_send(Command::Refresh(reply))
            .unwrap_or_else(|_| panic!("bounded fixture fits"));
        // Backpressure policy: one release into an empty capacity-one channel;
        // try_send cannot block this async test thread.
        release.try_send(()).unwrap();
        let snapshot = snapshot.await.unwrap().unwrap();
        assert_eq!(snapshot.page(None).await.unwrap()[0].count, 101);
        worker.shutdown().await.unwrap();
        let status = statistics.status();
        assert_eq!(
            (
                status.accepted,
                status.saved,
                status.expired,
                status.unsaved,
                status.pending
            ),
            (101, 101, 0, 0, 0)
        );
        assert_eq!(
            status.accepted,
            status.saved + status.expired + status.unsaved + status.pending
        );
        let database = Connection::open(&fixture.paths.database).unwrap();
        let ledger: (i64, i64, i64) = database
            .query_row(
                "SELECT MIN(second),MAX(second),SUM(count) FROM query_seconds",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            ledger,
            (NOW, NOW, 101),
            "receipt<=collector-now regression loses all 101"
        );
        let totals: (i64, i64, i64, i64) = database
            .query_row("SELECT accepted,saved,expired,unsaved FROM meta", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap();
        assert_eq!(totals, (101, 101, 0, 0));
        assert_eq!(totals.0, totals.1 + totals.2 + totals.3);
        assert_eq!(u64::try_from(totals.0).unwrap(), status.accepted);
        assert_eq!(u64::try_from(ledger.2).unwrap(), status.saved);
    }
}

// No events: clock call one opens SQLite; call two is final publication.
#[tokio::test(start_paused = true)]
async fn forced_abort_retains_open_and_drain_until_same_store_recovery() {
    for gate in [1, 2] {
        let fixture = Fixture::new();
        let paths = fixture.paths.clone();
        let (entered, waiting) = oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let mut producer = tokio::spawn(async move {
            let (_, worker) = StatisticsWorker::open_with(
                paths,
                move |paths, rx, tx, health, ready, done| {
                    let mut call = 0;
                    let mut entered = Some(entered);
                    store::run_with_clock(paths, rx, tx, health, ready, done, move || {
                        call += 1;
                        if call == gate {
                            entered.take().unwrap().send(()).unwrap();
                            blocked.recv().unwrap();
                        }
                        1_600_000_000
                    });
                },
                |_| panic!("fresh path"),
            )
            .await
            .unwrap();
            worker.shutdown().await.unwrap();
        });
        waiting.await.unwrap();
        let budget = Duration::from_millis(1);
        assert!(tokio::time::timeout(budget, &mut producer).await.is_err());
        producer.abort();
        assert!(producer.await.unwrap_err().is_cancelled());
        let retained = || {
            matches!(
                WRITERS.lock().unwrap().get(&fixture.paths.database),
                Some(Some(Pending::Running(..)))
            )
        };
        assert!(retained());
        // Even abandoning a recovery attempt must preserve the original join.
        assert!(
            tokio::time::timeout(budget, StatisticsWorker::open(fixture.paths.clone()))
                .await
                .is_err()
        );
        assert!(retained());
        let mut results = Vec::new();
        let (statistics, worker) = {
            let restart =
                StatisticsWorker::open_with(fixture.paths.clone(), store::run, |result| {
                    results.push(result)
                });
            tokio::pin!(restart);
            assert!(tokio::time::timeout(Duration::from_secs(3), &mut restart)
                .await
                .is_err());
            assert!(Reservation::claim(fixture.paths.database.clone()).is_err());
            // Force a real final publication error, not a mocked join result.
            if gate == 2 {
                fs::create_dir(&fixture.paths.snapshot).unwrap();
            }
            release.send(()).unwrap();
            restart.await.unwrap()
        };
        assert_eq!(results.len(), 1);
        assert_eq!(results.pop().unwrap().is_err(), gate == 2);
        if gate == 2 {
            fs::remove_dir(&fixture.paths.snapshot).unwrap();
        }
        let query = question("recovered.test", RecordType::A, DNSClass::IN);
        assert_eq!(statistics.record(&query), RecordOutcome::Accepted);
        worker.shutdown().await.unwrap();
        assert!(!WRITERS
            .lock()
            .unwrap()
            .contains_key(&fixture.paths.database));
    }
}
