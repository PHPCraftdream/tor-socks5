use crate::dns::*;
use crate::*;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "dns-save-skip-{tag}-{}-{}",
        std::process::id(),
        TEST_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn unchanged_data_is_not_written_twice_and_other_path_is_written() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let host = "save-skip-unchanged.test.invalid";
    let ip1: IpAddr = "203.0.113.220".parse().unwrap();
    let ip2: IpAddr = "203.0.113.221".parse().unwrap();
    forget_dns_answer(host);
    remember_doh_answer(host, &[ip1], Duration::from_secs(300));

    let dir = temp_dir("unchanged");
    let path_a = dir.join("dns-cache.txt");
    let path_b = dir.join("dns-cache-other.txt");

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path_a, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("first save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "first save must invoke the writer exactly once"
    );
    assert!(path_a.is_file(), "first save must publish the file");

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path_a, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("unchanged save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "an unchanged save must skip the write"
    );

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path_b, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("save to another path must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "a different path has no saved revision yet and must be written"
    );
    assert!(
        path_b.is_file(),
        "save to another path must publish its file"
    );

    remember_doh_answer(host, &[ip2], Duration::from_secs(300));
    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path_a, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("changed save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "a changed snapshot must be written again"
    );
    let file_text = std::fs::read_to_string(&path_a).unwrap();
    assert!(
        file_text.contains(&format!("{host}\t{ip2}")),
        "the updated answer must be published, got: {file_text}"
    );

    forget_dns_answer(host);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn failed_write_is_not_remembered_as_saved() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let host = "save-skip-fail.test.invalid";
    let ip: IpAddr = "203.0.113.222".parse().unwrap();
    forget_dns_answer(host);
    remember_doh_answer(host, &[ip], Duration::from_secs(300));

    let dir = temp_dir("fail");
    let path = dir.join("dns-cache.txt");

    let attempts = Arc::new(AtomicUsize::new(0));
    let writer_attempts = Arc::clone(&attempts);
    let result = save_persisted_dns_cache_with_writer(&path, move |_guard, _contents| {
        writer_attempts.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::other("injected write failure"))
    })
    .await;
    assert!(result.is_err(), "a failing writer must surface the error");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "the failing writer must be attempted exactly once"
    );
    assert!(!path.exists(), "a failed save must not publish the file");

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("retry after a failed save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the retry must not be skipped"
    );
    assert!(path.is_file(), "the retry must publish the file");
    let file_text = std::fs::read_to_string(&path).unwrap();
    assert!(
        file_text.contains(&format!("{host}\t{ip}")),
        "the retried save must publish the answer, got: {file_text}"
    );

    forget_dns_answer(host);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn future_dated_persisted_line_is_unused_but_survives_save() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let fresh_host = "future-keep-fresh.test.invalid";
    let future_host = "future-keep-ahead.test.invalid";
    let extra_host = "future-keep-extra.test.invalid";
    let fresh_ip: IpAddr = "203.0.113.223".parse().unwrap();
    let future_ip: IpAddr = "203.0.113.224".parse().unwrap();
    let extra_ip: IpAddr = "203.0.113.225".parse().unwrap();
    let now = now_unix();
    let future_stamp = now + 10 * 24 * 60 * 60;
    let future_line = format_persisted_line(
        future_host,
        &PersistedAnswer {
            addrs: vec![future_ip],
            resolved_at_unix: future_stamp,
        },
    );

    let dir = temp_dir("future-keep");
    let path = dir.join("dns-cache.txt");
    let initial = [
        format_persisted_line(
            fresh_host,
            &PersistedAnswer {
                addrs: vec![fresh_ip],
                resolved_at_unix: now - 60,
            },
        ),
        future_line.clone(),
    ]
    .join("\n");
    std::fs::write(&path, initial).unwrap();

    load_persisted_dns_cache(&path);

    assert_eq!(disk_fallback_answer(fresh_host), Some(vec![fresh_ip]));
    assert_eq!(
        disk_fallback_answer(future_host),
        None,
        "future-dated line must not be used as fallback"
    );
    assert_eq!(
        best_known_answer(future_host),
        None,
        "future-dated line must not be exported as best known"
    );

    remember_doh_answer(extra_host, &[extra_ip], Duration::from_secs(300));
    save_persisted_dns_cache(&path)
        .await
        .expect("save must succeed");

    let saved = std::fs::read_to_string(&path).unwrap();
    assert!(
        saved.lines().any(|line| line == future_line),
        "future-dated line must survive a save, got: {saved}"
    );

    forget_dns_answer(extra_host);
    {
        let mut store = disk_fallback_store().lock().unwrap();
        store.remove(fresh_host);
        store.remove(future_host);
        store.remove(extra_host);
    }
    {
        let mut deferred = deferred_future_dns_store().lock().unwrap();
        deferred.remove(future_host);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn negative_answer_between_saves_does_not_rewrite_unchanged_file() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let host = "save-skip-neg-live.test.invalid";
    let ip: IpAddr = "203.0.113.226".parse().unwrap();
    forget_dns_answer(host);
    remember_doh_answer(host, &[ip], Duration::from_secs(300));

    let dir = temp_dir("neg-live");
    let path = dir.join("dns-cache.txt");

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("first save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "first save must invoke the writer exactly once"
    );
    assert!(path.is_file(), "first save must publish the file");

    remember_doh_failure("save-skip-neg-only.test.invalid");

    let count = Arc::new(AtomicUsize::new(0));
    let writer_count = Arc::clone(&count);
    save_persisted_dns_cache_with_writer(&path, move |guard, contents| {
        writer_count.fetch_add(1, Ordering::SeqCst);
        guard.write_all(contents.as_bytes())
    })
    .await
    .expect("unchanged save must succeed");
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "a negative answer excluded from the file must not trigger a rewrite"
    );

    forget_dns_answer(host);
    forget_dns_answer("save-skip-neg-only.test.invalid");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn future_dated_line_becomes_usable_once_clock_passes_its_stamp() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let host = "future-clock-catchup.test.invalid";
    let ip: IpAddr = "203.0.113.227".parse().unwrap();
    let boot_now = 1_700_000_000u64;
    let stamp = boot_now + 60 * 60;

    let dir = temp_dir("future-clock");
    let path = dir.join("dns-cache.txt");
    let line = format_persisted_line(
        host,
        &PersistedAnswer {
            addrs: vec![ip],
            resolved_at_unix: stamp,
        },
    );
    std::fs::write(&path, line).unwrap();

    crate::dns_persist::with_test_now_unix(boot_now, || {
        load_persisted_dns_cache(&path);
        assert_eq!(disk_fallback_answer(host), None);
        assert_eq!(best_known_answer(host), None);
    });
    crate::dns_persist::with_test_now_unix(stamp + 60, || {
        assert_eq!(disk_fallback_answer(host), Some(vec![ip]));
        assert_eq!(best_known_answer(host).map(|h| h.addrs), Some(vec![ip]));
    });
    crate::dns_persist::with_test_now_unix(stamp + DNS_STALE_FALLBACK_WINDOW.as_secs() + 1, || {
        assert_eq!(disk_fallback_answer(host), None);
        assert_eq!(best_known_answer(host), None);
    });

    {
        let mut deferred = deferred_future_dns_store().lock().unwrap();
        deferred.remove(host);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_future_dated_line_survives_the_save_after_the_clock_is_corrected() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let host = "future-clock-save.test.invalid";
    let ip: IpAddr = "203.0.113.228".parse().unwrap();
    let boot_now = 1_700_000_000u64;
    let stamp = boot_now + 60 * 60;

    let dir = temp_dir("future-clock-save");
    let path = dir.join("dns-cache.txt");
    let line = format_persisted_line(
        host,
        &PersistedAnswer {
            addrs: vec![ip],
            resolved_at_unix: stamp,
        },
    );
    std::fs::write(&path, line).unwrap();
    crate::dns_persist::with_test_now_unix(boot_now, || load_persisted_dns_cache(&path));

    // The clock is corrected before the first save.
    let _clock = crate::dns_persist::set_test_now_unix(stamp + 60);
    save_persisted_dns_cache(&path).await.expect("save");

    let contents = std::fs::read_to_string(&path).expect("file");
    assert!(
        contents.lines().any(|line| line.starts_with(host)),
        "{contents}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_skipped_save_keeps_an_older_save_in_flight_from_replacing_the_file() {
    let _serial = super::DNS_GLOBAL_TEST_LOCK.lock().await;
    let kept = "save-order-kept.test.invalid";
    let passing = "save-order-passing.test.invalid";
    let first: IpAddr = "203.0.113.229".parse().unwrap();
    let second: IpAddr = "203.0.113.230".parse().unwrap();
    forget_dns_answer(passing);
    remember_doh_answer(kept, &[first], Duration::from_secs(300));
    let dir = temp_dir("save-order");
    let path = dir.join("dns-cache.txt");
    save_persisted_dns_cache(&path).await.expect("first save");
    let published = std::fs::read_to_string(&path).expect("file");

    remember_doh_answer(passing, &[second], Duration::from_secs(300));
    let (writing_tx, writing_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let older_path = path.clone();
    let older = tokio::spawn(async move {
        save_persisted_dns_cache_with_writer(&older_path, move |guard, contents| {
            let _ = writing_tx.send(());
            let _ = release_rx.recv();
            guard.write_all(contents.as_bytes())
        })
        .await
    });
    writing_rx.await.expect("the older save is writing");

    // Back to what the file holds: the newer save writes nothing.
    forget_dns_answer(passing);
    save_persisted_dns_cache(&path).await.expect("newer save");
    release_tx.send(()).expect("release");
    older.await.expect("join").expect("older save");

    assert_eq!(std::fs::read_to_string(&path).expect("file"), published);
    forget_dns_answer(kept);
    let _ = std::fs::remove_dir_all(&dir);
}
