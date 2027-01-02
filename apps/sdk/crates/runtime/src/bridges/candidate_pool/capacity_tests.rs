// Shared fixtures for the enclosing candidate pool tests.
fn tmp_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tor-socks5-candpool-test-{}-{}",
        std::process::id(),
        seq
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn b(line: &str) -> BridgeLine {
    line.parse().expect("test bridge parses")
}

const A: &str = "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0";
const A_OTHER_PARAMS: &str =
    "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=YYY iat-mode=1";
const B: &str =
    "obfs4 5.6.7.8:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=WWW iat-mode=0";
const WT: &str =
    "webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://e.com/x ver=0.0.3";
const WT_NEW: &str =
    "webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://e.com/new ver=0.0.3";

fn empty(path: PathBuf) -> CandidatePool {
    CandidatePool {
        path,
        entries: Vec::new(),
        keys: HashSet::new(),
        cursor: [0; 2],
    }
}

fn bridges(pool: &CandidatePool) -> Vec<BridgeLine> {
    pool.entries.iter().map(|e| e.bridge.clone()).collect()
}

#[test]
fn cap_applies_to_load_and_merge_and_bad_utf8_consumes_its_marker() {
    let dir = tmp_dir();
    let path = dir.join("pool.log");
    let mut bytes = format!("{A}\n{DEFERRED}2\n").into_bytes();
    bytes.extend_from_slice(b"broken\xff\n");
    bytes.extend_from_slice(format!("{B}\n").as_bytes());
    for port in 1..=MAX_CANDIDATES {
        let row = A.replace(":80", &format!(":{port}"));
        bytes.extend_from_slice(format!("{row}\n").as_bytes());
    }
    fs::write(&path, bytes).unwrap();
    let mut pool = CandidatePool::load(path).unwrap();
    assert_eq!(pool.len(), 5_000);
    let key_b = key_of(&b(B));
    assert!(pool
        .entries
        .iter()
        .any(|entry| entry.key.as_ref() == &key_b && entry.deferrals == 0));
    assert_eq!(pool.merge([b(WT)], &HashSet::new()), 1);
    assert_eq!(pool.take(2), [b(WT), b(A)]);
    assert_eq!(pool.merge([b(WT), b(A), b(WT_NEW)], &HashSet::new()), 2);
    assert_eq!(pool.len(), 5_000);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn full_failed_pool_advances_through_identical_refreshes_without_charging() {
    let dir = tmp_dir();
    let path = dir.join("pool.log");
    let mut pool = empty(path.clone());
    let candidate = |port: usize| b(&A.replace(":80", &format!(":{port}")));
    let exclude = HashSet::from([key_of(&b(B))]);
    assert_eq!(pool.merge((1..=5000).map(candidate), &exclude), 5000);
    let attempted = bridges(&pool)[..12].to_vec();
    pool.defer(&attempted, false);
    let old = bridges(&pool);
    assert_eq!(pool.merge([], &exclude), 0);
    assert_eq!(pool.merge([b(B), b(A)], &exclude), 0);
    assert_eq!(bridges(&pool), old);
    assert!(pool.entries.iter().all(|entry| entry.deferrals == 0));

    let fresh: Vec<_> = (5001..=5020).map(candidate).collect();
    assert_eq!(pool.merge(fresh.iter().cloned(), &exclude), 4);
    assert_eq!(&bridges(&pool)[..4], &fresh[..4]);
    assert_eq!(&bridges(&pool)[4..], &old[..4996]);
    pool.defer(&fresh[..4], false);
    pool.save().unwrap();
    let mut loaded = CandidatePool::load(path).unwrap();
    assert_eq!(loaded.cursor, [4, 0]);
    assert_eq!(bridges(&loaded), bridges(&pool));
    assert_eq!(loaded.keys, pool.keys);
    for batch in fresh[4..].as_chunks::<4>().0 {
        let before = bridges(&loaded);
        assert_eq!(loaded.merge(fresh.iter().cloned(), &exclude), 4);
        assert_eq!(&bridges(&loaded)[..4], batch);
        assert_eq!(&bridges(&loaded)[4..], &before[..4996]);
        loaded.defer(batch, false);
        assert_eq!(loaded.keys.len(), 5000);
    }
    assert_eq!(loaded.merge(fresh.iter().cloned(), &exclude), 4);
    assert_eq!(&bridges(&loaded)[..4], &fresh[..4]);
    let before = bridges(&loaded);
    assert_eq!(loaded.merge(fresh[..4].iter().cloned(), &exclude), 0);
    assert_eq!(loaded.merge([], &exclude), 0);
    assert_eq!(loaded.cursor, [4, 0]);
    assert_eq!(bridges(&loaded), before);
    assert_eq!(loaded.merge([b(WT)], &exclude), 1);
    assert_eq!(loaded.len(), 5000);
    assert_eq!(loaded.keys.len(), 5000);
    assert!(loaded.entries.iter().all(|entry| entry.deferrals == 0));
    assert_eq!(loaded.take(1), [b(WT)]);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn full_pool_shares_slots_across_transports_in_either_source_order() {
    let candidate = |port: usize| b(&A.replace(":80", &format!(":{port}")));
    let obfs: Vec<_> = (5001..=5012).map(candidate).collect();
    let wt: Vec<_> = (1..=12)
        .map(|n| b(&WT.replace("/x", &format!("/{n}"))))
        .collect();
    let exclude = HashSet::new();
    for (first, second) in [(&obfs, &wt), (&wt, &obfs)] {
        let mut pool = empty(PathBuf::from("mem"));
        assert_eq!(pool.merge((1..=5000).map(candidate), &exclude), 5000);
        for i in (0..12).step_by(2) {
            let rows = first.iter().chain(second).cloned();
            assert_eq!(pool.merge(rows, &exclude), 4);
            let batch = bridges(&pool)[..4].to_vec();
            assert_eq!(
                batch,
                [
                    obfs[i].clone(),
                    wt[i].clone(),
                    obfs[i + 1].clone(),
                    wt[i + 1].clone(),
                ]
            );
            pool.defer(&batch, false);
        }
        assert_eq!(pool.len(), 5000);
        assert_eq!(pool.keys.len(), 5000);
    }
}
