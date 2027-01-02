// Verifies `CandidatePool` never rebuilds a key for an entry it already holds.
//
// On the old code `save` re-keyed every pooled bridge to index `keys`,
// `rotate_to_back` and `remove_all` re-keyed every pooled entry during their
// retain/rotate scans, and `defer` re-keyed `remove_all`'s expired clones plus
// all of `rotate_to_back`, so each operation multiplied `key_of` calls by the
// pool size (20 here) instead of keying only the caller's input slices.
#[test]
fn key_of_runs_only_for_inputs_not_pool_entries() {
    let dir = tmp_dir();
    let path = dir.join("keys.log");
    let pool_bridges: Vec<BridgeLine> = (1..=20)
        .map(|i| {
            b(&format!(
                "webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://e.com/{i} ver=0.0.3"
            ))
        })
        .collect();
    let mut content = String::new();
    for bridge in &pool_bridges {
        content.push_str(&bridge.to_string());
        content.push('\n');
    }
    fs::write(&path, content).unwrap();
    let mut pool = CandidatePool::load(path).unwrap();
    assert_eq!(pool.len(), 20);

    let deferred: Vec<BridgeLine> = pool_bridges[..3].to_vec();
    let removed: Vec<BridgeLine> = pool_bridges[18..].to_vec();

    reset_key_build_count();
    pool.defer(&deferred, true);
    pool.remove_all(&removed);
    pool.save().unwrap();

    let expected = (deferred.len() + removed.len()) as u64;
    assert_eq!(
        key_build_count(),
        expected,
        "only the caller-supplied inputs may be keyed; pooled entries reuse stored keys"
    );
    let _ = fs::remove_dir_all(&dir);
}
